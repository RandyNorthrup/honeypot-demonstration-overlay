using System.Diagnostics;
using System.Text.RegularExpressions;
using Honeypot.Core;

namespace Honeypot.Tunnel;

/// <summary>
/// Account-free TCP tunnels through the public bore.pub relay using the bore
/// client. The relay assigns random public ports, so quiet periods are
/// expected; status is Online only when bore prints its assigned endpoint.
/// If bore is missing or the relay refuses, status is Failed with the reason.
/// There is no fallback to direct exposure. Bore is MIT-licensed; the pinned
/// binary and its SHA-256 are recorded in PLAN.md.
/// </summary>
public sealed partial class BoreTunnelProvider : ITunnelProvider, IDisposable
{
    private readonly string? _borePath;
    private readonly List<Process> _processes = [];
    private readonly Dictionary<string, string> _endpoints = new(StringComparer.Ordinal);
    private TunnelState _state = TunnelState.Offline;
    private string _detail = "Tunnel off.";

    /// <summary>Creates a provider using an explicit bore path, or resolution at start.</summary>
    public BoreTunnelProvider(string? borePath = null)
    {
        _borePath = borePath;
    }

    /// <inheritdoc/>
    public string Name => "Bore tunnel (bore.pub, no account)";

    /// <inheritdoc/>
    public TunnelStatus Status => new(_state, _detail, new Dictionary<string, string>(_endpoints, StringComparer.Ordinal));

    /// <summary>Extracts a bore.pub endpoint from bore output, or null.</summary>
    public static string? ParseEndpoint(string? line)
    {
        if (string.IsNullOrWhiteSpace(line))
        {
            return null;
        }

        var match = BoreEndpointPattern().Match(line);
        return match.Success ? match.Value : null;
    }

    /// <summary>Finds bore.exe beside the app, in workspace tools, or on PATH.</summary>
    public static string? ResolveBorePath()
    {
        string[] candidates =
        [
            Path.Combine(AppContext.BaseDirectory, "bore.exe"),
            Path.Combine(AppContext.BaseDirectory, "tools", "bore.exe"),
            Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "tools", "bore", "bore.exe")),
            "bore.exe",
        ];

        foreach (var candidate in candidates)
        {
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        return null;
    }

    /// <inheritdoc/>
    public async Task<TunnelStatus> StartAsync(
        IReadOnlyDictionary<HoneypotService, int> localPorts, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(localPorts);
        await StopAsync().ConfigureAwait(false);
        var borePath = _borePath ?? ResolveBorePath() ?? string.Empty;
        if (string.IsNullOrEmpty(borePath) || !File.Exists(borePath))
        {
            _state = TunnelState.Failed;
            _detail = "Bore tunnel client not found. Place bore.exe with the app (see README); no internet exposure.";
            return Status;
        }

        _state = TunnelState.Connecting;
        _detail = "Connecting tunnel relay…";
        foreach ((var service, var localPort) in localPorts)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var startInfo = new ProcessStartInfo
            {
                FileName = borePath,
                Arguments = $"local {localPort} --to bore.pub",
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
                _detail = $"Bore failed to launch: {exception.Message}";
                return Status;
            }
            catch (InvalidOperationException exception)
            {
                _state = TunnelState.Failed;
                _detail = $"Bore failed to launch: {exception.Message}";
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
                _detail = "Bore relay closed every connection. No internet exposure; listeners stay on localhost.";
                return Status;
            }

            await Task.Delay(250, cancellationToken).ConfigureAwait(false);
        }

        if (_endpoints.Count > 0)
        {
            _state = TunnelState.Online;
            _detail = "Tunnel online via bore.pub. Public ports are relay-assigned and random.";
        }
        else
        {
            _state = TunnelState.Failed;
            _detail = "Bore relay did not assign a public endpoint in time. No internet exposure; listeners stay on localhost.";
        }

        return Status;
    }

    /// <inheritdoc/>
    public Task StopAsync()
    {
        KillAll();
        _endpoints.Clear();
        _state = TunnelState.Offline;
        _detail = "Tunnel off.";
        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public void Dispose() => KillAll();

    private void KillAll()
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
    }

    [GeneratedRegex(@"bore\.pub:\d{2,5}")]
    private static partial Regex BoreEndpointPattern();
}
