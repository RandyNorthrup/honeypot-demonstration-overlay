using System.Net;
using System.Net.Sockets;
using System.Text;
using Honeypot.Core;

namespace Honeypot.Listeners;

/// <summary>Default local ports. High ports need no admin rights in local mode.</summary>
public static class DefaultPorts
{
    /// <summary>Returns the default localhost port map for all five services.</summary>
    public static IReadOnlyDictionary<HoneypotService, int> Local() =>
        new Dictionary<HoneypotService, int>
        {
            [HoneypotService.Ssh] = 2222,
            [HoneypotService.Ftp] = 2121,
            [HoneypotService.Http] = 18080,
            [HoneypotService.Rdp] = 33389,
            [HoneypotService.Smb] = 18445,
        };
}

/// <summary>Five bounded, loopback-only responders that emit fixed interaction labels.</summary>
public sealed class ListenerEngine : IAsyncDisposable
{
    private const int MaxLineBytes = 1024;
    private const int MaxFtpCommands = 4;
    private const int MaxActiveClients = 32;
    private const int MaxInteractionsPerPeerPerWindow = 48;
    private const int MaxTrackedPeers = 256;
    private const int ProbeBytes = 18;
    private static readonly TimeSpan ClientLifetime = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan PeerWindow = TimeSpan.FromSeconds(5);
    private static readonly byte[] RdpNegotiationFailure =
    [
        0x03, 0x00, 0x00, 0x13, 0x0E, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x03, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    ];

    private readonly IReadOnlyDictionary<HoneypotService, int> _requestedPorts;
    private readonly Func<HoneypotEvent, Task> _emit;
    private readonly Dictionary<HoneypotService, TcpListener> _listeners = [];
    private readonly List<Task> _acceptLoops = [];
    private readonly CancellationTokenSource _shutdown = new();
    private readonly SemaphoreSlim _clients = new(MaxActiveClients);
    private readonly Dictionary<IPAddress, int> _peerCounts = [];
    private readonly object _peerGate = new();
    private long _windowStart = TimeProvider.System.GetTimestamp();

    /// <summary>Creates an engine bound to localhost on the requested ports (0 means an available port).</summary>
    public ListenerEngine(IReadOnlyDictionary<HoneypotService, int> ports, Func<HoneypotEvent, Task> emit)
    {
        ArgumentNullException.ThrowIfNull(ports);
        ArgumentNullException.ThrowIfNull(emit);
        _requestedPorts = ports;
        _emit = emit;
    }

    /// <summary>Actual bound ports after startup.</summary>
    public IReadOnlyDictionary<HoneypotService, int> BoundPorts { get; private set; } =
        new Dictionary<HoneypotService, int>();

    /// <summary>Completes when any accept loop exits.</summary>
    public Task Completion => Task.WhenAny(_acceptLoops).Unwrap();

    /// <summary>Binds all ports before accepting any traffic.</summary>
    public void Start(Action? onBound = null)
    {
        var bound = new Dictionary<HoneypotService, int>();
        foreach ((var service, var port) in _requestedPorts)
        {
            var listener = new TcpListener(IPAddress.Loopback, port) { ExclusiveAddressUse = true };
            listener.Start();
            _listeners.Add(service, listener);
            bound.Add(service, ((IPEndPoint)listener.LocalEndpoint).Port);
        }

        BoundPorts = bound;
        onBound?.Invoke();
        foreach ((var service, var listener) in _listeners)
        {
            _acceptLoops.Add(AcceptLoopAsync(service, listener, _shutdown.Token));
        }
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        await _shutdown.CancelAsync().ConfigureAwait(false);
        foreach (var listener in _listeners.Values)
        {
            listener.Stop();
        }

        try
        {
            await Task.WhenAll(_acceptLoops).ConfigureAwait(false);
        }
        finally
        {
            _clients.Dispose();
            _shutdown.Dispose();
        }
    }

    private async Task AcceptLoopAsync(HoneypotService service, TcpListener listener, CancellationToken token)
    {
        var handlers = new List<Task>();
        try
        {
            while (!token.IsCancellationRequested)
            {
                var client = await listener.AcceptTcpClientAsync(token).ConfigureAwait(false);
                handlers.Add(HandleClientAsync(service, client, token));
                handlers.RemoveAll(task => task.IsCompletedSuccessfully);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            // Normal shutdown.
        }
        catch (SocketException) when (token.IsCancellationRequested)
        {
            // Listener closed during shutdown.
        }
        finally
        {
            await Task.WhenAll(handlers).ConfigureAwait(false);
        }
    }

    private async Task HandleClientAsync(HoneypotService service, TcpClient client, CancellationToken token)
    {
        using (client)
        {
            var peer = (IPEndPoint)client.Client.RemoteEndPoint!;
            await _emit(HoneypotEvent.CreateConnection(DateTimeOffset.UtcNow, service, peer.ToString())).ConfigureAwait(false);
            if (token.IsCancellationRequested || !AllowInteraction(peer.Address) || !_clients.Wait(0, CancellationToken.None))
            {
                return;
            }

            using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(token);
            lifetime.CancelAfter(ClientLifetime);
            try
            {
                var stream = client.GetStream();
                switch (service)
                {
                    case HoneypotService.Ssh:
                        await HandleSshAsync(stream, peer, lifetime.Token).ConfigureAwait(false);
                        break;
                    case HoneypotService.Ftp:
                        await HandleFtpAsync(stream, peer, lifetime.Token).ConfigureAwait(false);
                        break;
                    case HoneypotService.Http:
                        await HandleHttpAsync(stream, peer, lifetime.Token).ConfigureAwait(false);
                        break;
                    case HoneypotService.Rdp:
                    case HoneypotService.Smb:
                        await HandleProbeAsync(stream, peer, service, lifetime.Token).ConfigureAwait(false);
                        break;
                }
            }
            catch (OperationCanceledException) when (lifetime.IsCancellationRequested)
            {
                // Client lifetime expired or the worker is stopping.
            }
            catch (IOException)
            {
                // Peer disconnected during an exchange.
            }
            catch (SocketException)
            {
                // Peer disconnected before a stream was available.
            }
            finally
            {
                _clients.Release();
            }
        }
    }

    private bool AllowInteraction(IPAddress address)
    {
        lock (_peerGate)
        {
            if (TimeProvider.System.GetElapsedTime(_windowStart) >= PeerWindow)
            {
                _peerCounts.Clear();
                _windowStart = TimeProvider.System.GetTimestamp();
            }

            var count = _peerCounts.GetValueOrDefault(address);
            if (count >= MaxInteractionsPerPeerPerWindow || (count == 0 && _peerCounts.Count >= MaxTrackedPeers))
            {
                return false;
            }

            _peerCounts[address] = count + 1;
            return true;
        }
    }

    private async Task HandleSshAsync(NetworkStream stream, IPEndPoint peer, CancellationToken token)
    {
        await WriteAsciiAsync(stream, "SSH-2.0-HoneypotDemo\r\n", token).ConfigureAwait(false);
        await EmitAttemptAsync(HoneypotService.Ssh, peer,
            ProtocolClassifier.ClassifySsh(await ReadLineAsync(stream, token).ConfigureAwait(false))).ConfigureAwait(false);
    }

    private async Task HandleFtpAsync(NetworkStream stream, IPEndPoint peer, CancellationToken token)
    {
        await WriteAsciiAsync(stream, "220 Honeypot demonstration\r\n", token).ConfigureAwait(false);
        for (var exchange = 0; exchange < MaxFtpCommands; exchange++)
        {
            var command = ProtocolClassifier.ClassifyFtpLine(await ReadLineAsync(stream, token).ConfigureAwait(false));
            if (command is null)
            {
                return;
            }

            await EmitAttemptAsync(HoneypotService.Ftp, peer, command).ConfigureAwait(false);
            if (command == "FTP-USER")
            {
                await WriteAsciiAsync(stream, "331 Password required\r\n", token).ConfigureAwait(false);
                continue;
            }

            await WriteAsciiAsync(stream, "530 Access denied\r\n", token).ConfigureAwait(false);
            return;
        }
    }

    private async Task HandleHttpAsync(NetworkStream stream, IPEndPoint peer, CancellationToken token)
    {
        var buffer = new byte[MaxLineBytes];
        var length = 0;
        var lineEnd = -1;
        while (length < buffer.Length && lineEnd < 0)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(length), token).ConfigureAwait(false);
            if (read == 0)
            {
                return;
            }

            lineEnd = Array.IndexOf(buffer, (byte)'\n', length, read);
            length += read;
        }

        var attempt = lineEnd < 0 ? null : ProtocolClassifier.ClassifyHttp(Encoding.ASCII.GetString(buffer, 0, lineEnd).TrimEnd('\r'));
        await EmitAttemptAsync(HoneypotService.Http, peer, attempt).ConfigureAwait(false);
        var login = attempt == ProtocolClassifier.HttpLogin;
        var status = login ? "403 Forbidden" : attempt is null ? "400 Bad Request" : "200 OK";
        var body = login
            ? "<h1>Simulated login denied</h1>"
            : "<h1>Honeypot demonstration</h1><form method=\"post\" action=\"/login\"><button>Simulate failed login</button></form>";
        var html = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">" +
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>Honeypot demonstration</title></head>" +
            $"<body>{body}</body></html>";
        await WriteAsciiAsync(stream, $"HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\n" +
            $"Content-Length: {Encoding.ASCII.GetByteCount(html)}\r\nConnection: close\r\n\r\n{html}", token).ConfigureAwait(false);
    }

    private async Task HandleProbeAsync(NetworkStream stream, IPEndPoint peer, HoneypotService service, CancellationToken token)
    {
        var buffer = new byte[ProbeBytes];
        var required = service == HoneypotService.Rdp ? 11 : 4;
        await stream.ReadExactlyAsync(buffer.AsMemory(0, required), token).ConfigureAwait(false);
        if (service == HoneypotService.Smb)
        {
            var offset = buffer[0] == 0 ? 4 : 0;
            if (offset != 0)
            {
                await stream.ReadExactlyAsync(buffer.AsMemory(required, offset), token).ConfigureAwait(false);
                required += offset;
            }

            var signatureBytes = buffer[offset] == 0xFE ? 14 : 5;
            await stream.ReadExactlyAsync(buffer.AsMemory(required, offset + signatureBytes - required), token).ConfigureAwait(false);
            required = offset + signatureBytes;
        }

        var attempt = service == HoneypotService.Rdp
            ? ProtocolClassifier.ClassifyRdp(buffer.AsSpan(0, required))
            : ProtocolClassifier.ClassifySmb(buffer.AsSpan(0, required));
        await EmitAttemptAsync(service, peer, attempt).ConfigureAwait(false);
        if (attempt is not null && service == HoneypotService.Rdp)
        {
            await stream.WriteAsync(RdpNegotiationFailure, token).ConfigureAwait(false);
        }
    }

    private Task EmitAttemptAsync(HoneypotService service, IPEndPoint peer, string? label) =>
        label is null ? Task.CompletedTask :
            _emit(HoneypotEvent.CreateAttempt(DateTimeOffset.UtcNow, service, peer.ToString(), label));

    private static async Task<string> ReadLineAsync(NetworkStream stream, CancellationToken token)
    {
        var buffer = new byte[MaxLineBytes];
        for (var i = 0; i < buffer.Length; i++)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(i, 1), token).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            if (buffer[i] == (byte)'\n')
            {
                return Encoding.ASCII.GetString(buffer, 0, i).TrimEnd('\r');
            }
        }

        return string.Empty;
    }

    private static async Task WriteAsciiAsync(NetworkStream stream, string text, CancellationToken token) =>
        await stream.WriteAsync(Encoding.ASCII.GetBytes(text), token).ConfigureAwait(false);
}
