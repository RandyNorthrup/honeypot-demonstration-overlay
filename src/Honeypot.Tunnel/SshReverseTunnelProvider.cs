using System.Diagnostics;
using System.Text.RegularExpressions;
using Honeypot.Core;

namespace Honeypot.Tunnel;

/// <summary>
/// Account-free TCP tunnels through a public SSH relay (serveo.net) using the
/// Windows OpenSSH client. The relay assigns random public ports, so quiet
/// periods are expected; status is Online only when the relay prints an
/// assigned endpoint. If ssh or the relay is unavailable, status is Failed
/// with the reason. There is no fallback to direct exposure.
/// </summary>
public sealed partial class SshReverseTunnelProvider : ITunnelProvider, IDisposable
{
    private const string RelayHost = "serveo.net";
    private readonly List<Process> _processes = [];
    private readonly Dictionary<string, string> _endpoints = new(StringComparer.Ordinal);
    private TunnelState _state = TunnelState.Offline;
    private string _detail = "Tunnel off.";

    /// <inheritdoc/>
    public string Name => "SSH reverse tunnel (serveo.net, no account)";

    /// <inheritdoc/>
    public TunnelStatus Status => new(_state, _detail, new Dictionary<string, string>(_endpoints, StringComparer.Ordinal));

    /// <summary>Extracts a public endpoint (host:port) from relay output, or null.</summary>
    public static string? ParseEndpoint(string? line)
    {
        if (string.IsNullOrWhiteSpace(line))
        {
            return null;
        }

        var match = EndpointPattern().Match(line);
        return match.Success ? match.Value : null;
    }

    /// <inheritdoc/>
    public async Task<TunnelStatus> StartAsync(
        IReadOnlyDictionary<HoneypotService, int> localPorts, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(localPorts);
        await StopAsync().ConfigureAwait(false);
        _state = TunnelState.Connecting;
        _detail = "Connecting tunnel relay…";

        foreach ((var service, var localPort) in localPorts)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var startInfo = new ProcessStartInfo
            {
                FileName = "ssh.exe",
                Arguments = $"-N -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL " +
                    $"-o ServerAliveInterval=30 -o ExitOnForwardFailure=yes " +
                    $"-R 0:127.0.0.1:{localPort} {RelayHost}",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };

            Process? process = null;
            try
            {
                process = new Process { StartInfo = startInfo, EnableRaisingEvents = true };
                var serviceName = service.ToString().ToUpperInvariant();
                process.OutputDataReceived += (_, args) => CaptureEndpoint(serviceName, args.Data);
                process.ErrorDataReceived += (_, args) => CaptureEndpoint(serviceName, args.Data);
                process.Start();
                process.BeginOutputReadLine();
                process.BeginErrorReadLine();
                _processes.Add(process);
                process = null;
            }
            catch (System.ComponentModel.Win32Exception exception)
            {
                _state = TunnelState.Failed;
                _detail = $"Tunnel client failed to launch: {exception.Message}";
                return Status;
            }
            catch (InvalidOperationException exception)
            {
                _state = TunnelState.Failed;
                _detail = $"Tunnel client failed to launch: {exception.Message}";
                return Status;
            }
            finally
            {
                process?.Dispose();
            }
        }

        for (var waited = 0; waited < 60 && _endpoints.Count == 0; waited++)
        {
            if (_processes.All(process => process.HasExited))
            {
                _state = TunnelState.Failed;
                _detail = "Tunnel relay closed every connection. No internet exposure; listeners stay on localhost.";
                return Status;
            }

            await Task.Delay(250, cancellationToken).ConfigureAwait(false);
        }

        if (_endpoints.Count > 0)
        {
            _state = TunnelState.Online;
            _detail = $"Tunnel online via {RelayHost}. Public ports are relay-assigned and random.";
        }
        else
        {
            _state = TunnelState.Failed;
            _detail = "Tunnel relay did not assign a public endpoint in time. No internet exposure; listeners stay on localhost.";
        }

        return Status;
    }

    /// <inheritdoc/>
    public Task StopAsync()
    {
        foreach (var process in _processes)
        {
            try
            {
                if (!process.HasExited)
                {
                    process.Kill(entireProcessTree: true);
                }
            }
            catch (InvalidOperationException)
            {
                // Already exited.
            }

            process.Dispose();
        }

        _processes.Clear();
        _endpoints.Clear();
        _state = TunnelState.Offline;
        _detail = "Tunnel off.";
        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        foreach (var process in _processes)
        {
            try
            {
                if (!process.HasExited)
                {
                    process.Kill(entireProcessTree: true);
                }
            }
            catch (InvalidOperationException)
            {
                // Already exited.
            }

            process.Dispose();
        }

        _processes.Clear();
    }

    private void CaptureEndpoint(string serviceName, string? line)
    {
        var endpoint = ParseEndpoint(line);
        if (endpoint is not null)
        {
            lock (_endpoints)
            {
                _endpoints[serviceName] = endpoint;
            }
        }
        else if (!string.IsNullOrWhiteSpace(line) && _state == TunnelState.Connecting)
        {
            _detail = $"Relay: {line.Trim()}";
        }
    }

    [GeneratedRegex(@"[a-zA-Z0-9.-]+:\d{2,5}")]
    private static partial Regex EndpointPattern();
}
