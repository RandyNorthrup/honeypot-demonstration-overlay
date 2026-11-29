using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Text.Json;
using Honeypot.Core;
using Honeypot.Listeners;

namespace Honeypot.App;

internal enum WorkerState
{
    Stopped,
    Starting,
    Running,
    Failed,
}

internal sealed record WorkerStatus(
    WorkerState State, string Detail, string Identity, IReadOnlyDictionary<string, int> Ports, bool StopVerified);

/// <summary>Runs and monitors the loopback worker. Control calls are serialized by the host.</summary>
internal sealed class WorkerSupervisor(Session session, string contentRoot)
{
    private const int MaxWorkerLineLength = 2048;
    private static readonly TimeSpan ReadyTimeout = TimeSpan.FromSeconds(4);
    private static readonly TimeSpan ShutdownTimeout = TimeSpan.FromSeconds(2);
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
    private static readonly IReadOnlyDictionary<HoneypotService, int> DefaultListenerPorts = DefaultPorts.Local();

    private readonly object _gate = new();
    private Process? _process;
    private Task? _reader;
    private bool _stopping;
    private WorkerStatus _status = new(WorkerState.Stopped, "Listeners off.", string.Empty, new Dictionary<string, int>(), false);

    internal WorkerStatus Status
    {
        get
        {
            lock (_gate)
            {
                return _status;
            }
        }
    }

    internal async Task StartAsync(IReadOnlyCollection<HoneypotService> services, Action activateSession)
    {
        if (_process is not null)
        {
            await StopAsync().ConfigureAwait(false);
        }

        var expectedPorts = services.ToDictionary(service => service.ToString(), service => DefaultListenerPorts[service], StringComparer.Ordinal);
        var launch = ResolveWorkerLaunch();
        if (launch is null)
        {
            SetStatus(new(WorkerState.Failed, "Worker build missing. Build the full solution.", string.Empty, expectedPorts, false));
            return;
        }

        SetStatus(new(WorkerState.Starting, "Starting loopback listeners.", string.Empty, expectedPorts, false));
        foreach (var service in services)
        {
            launch.ArgumentList.Add(service.ToString());
        }

        try
        {
            _process = Process.Start(launch);
        }
        catch (System.ComponentModel.Win32Exception)
        {
            SetStatus(Status with { State = WorkerState.Failed, Detail = "Windows could not launch the worker." });
            return;
        }

        if (_process is null)
        {
            SetStatus(Status with { State = WorkerState.Failed, Detail = "The worker process did not start." });
            return;
        }

        var ready = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        _reader = ReadWorkerAsync(_process, expectedPorts, ready, activateSession);
        try
        {
            if (await ready.Task.WaitAsync(ReadyTimeout).ConfigureAwait(false))
            {
                return;
            }
        }
        catch (TimeoutException)
        {
            SetStatus(Status with { State = WorkerState.Failed, Detail = "Worker startup timed out." });
        }

        var failure = Status.Detail;
        await StopAsync().ConfigureAwait(false);
        SetStatus(Status with { State = WorkerState.Failed, Detail = failure });
    }

    internal async Task StopAsync()
    {
        var previous = Status;
        lock (_gate)
        {
            _stopping = true;
        }

        try
        {
            if (_process is not null)
            {
                _process.StandardInput.Close();
                try
                {
                    await _process.WaitForExitAsync().WaitAsync(ShutdownTimeout).ConfigureAwait(false);
                }
                catch (TimeoutException)
                {
                    KillWorker(_process);
                    await _process.WaitForExitAsync().WaitAsync(ShutdownTimeout).ConfigureAwait(false);
                }

                if (_reader is not null)
                {
                    await _reader.WaitAsync(ShutdownTimeout).ConfigureAwait(false);
                }

                _process.Dispose();
                _process = null;
                _reader = null;
            }

            var ports = previous.Ports.Values.ToHashSet();
            var closed = ports.Count == 0 ? previous.StopVerified :
                !IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Any(endpoint => ports.Contains(endpoint.Port));
            SetStatus(previous with
            {
                State = closed || ports.Count == 0 ? WorkerState.Stopped : WorkerState.Failed,
                Detail = closed ? "Listeners off. Selected ports verified closed." :
                    ports.Count == 0 ? "Listeners off." : "Could not verify that selected ports are closed.",
                Identity = string.Empty,
                Ports = closed ? new Dictionary<string, int>() : previous.Ports,
                StopVerified = closed,
            });
        }
        catch (Exception exception) when (exception is IOException or TimeoutException or System.ComponentModel.Win32Exception)
        {
            SetStatus(previous with { State = WorkerState.Failed, Detail = "Could not stop or verify the worker.", StopVerified = false });
            throw;
        }
        finally
        {
            lock (_gate)
            {
                _stopping = false;
            }
        }
    }

    private void SetStatus(WorkerStatus status)
    {
        lock (_gate)
        {
            _status = status;
        }
    }

    private async Task ReadWorkerAsync(
        Process process, Dictionary<string, int> expectedPorts, TaskCompletionSource<bool> ready, Action activateSession)
    {
        try
        {
            var first = await process.StandardOutput.ReadLineAsync().ConfigureAwait(false);
            if (first is null || !TryReadReady(first, expectedPorts, out var identity))
            {
                FailWorker("Worker startup failed. Check that the selected ports are free.", pause: false);
                return;
            }

            lock (_gate)
            {
                if (_stopping || _status.State != WorkerState.Starting)
                {
                    return;
                }

                activateSession();
                _status = new(WorkerState.Running, "Listeners running on loopback.", identity, expectedPorts, false);
            }
            ready.TrySetResult(true);
            while (await process.StandardOutput.ReadLineAsync().ConfigureAwait(false) is { } line)
            {
                if (line.Length > MaxWorkerLineLength || !TryReadEvent(line, expectedPorts, out var honeypotEvent))
                {
                    FailWorker("Worker sent an invalid event. Listeners were stopped.", pause: true);
                    return;
                }

                session.RecordEvent(honeypotEvent);
            }

            FailWorker("Worker exited. Listeners are off.", pause: true);
        }
        catch (IOException)
        {
            FailWorker("Worker communication or log write failed. Listeners were stopped.", pause: true);
        }
        catch (UnauthorizedAccessException)
        {
            FailWorker("Log access failed. Listeners were stopped.", pause: true);
        }
        finally
        {
            lock (_gate)
            {
                if (!_stopping)
                {
                    KillWorker(process);
                }
            }

            ready.TrySetResult(false);
        }
    }

    private void FailWorker(string detail, bool pause)
    {
        lock (_gate)
        {
            if (!_stopping)
            {
                _status = _status with { State = WorkerState.Failed, Detail = detail };
                if (pause && session.Snapshot().TimerState == SessionTimerState.Running)
                {
                    session.Pause();
                }
            }
        }
    }

    private static bool TryReadReady(string line, Dictionary<string, int> expected, out string identity)
    {
        identity = string.Empty;
        if (line.Length > MaxWorkerLineLength)
        {
            return false;
        }

        try
        {
            using var message = JsonDocument.Parse(line);
            var root = message.RootElement;
            if (!HasType(root, "ready") ||
                !root.TryGetProperty("identity", out var name) || name.ValueKind != JsonValueKind.String ||
                !root.TryGetProperty("ports", out var ports) || ports.ValueKind != JsonValueKind.Object ||
                ports.EnumerateObject().Count() != expected.Count)
            {
                return false;
            }

            identity = name.GetString() ?? string.Empty;
            return identity.Length > 0 && expected.All(entry =>
                ports.TryGetProperty(entry.Key, out var port) && port.ValueKind == JsonValueKind.Number &&
                port.TryGetInt32(out var boundPort) && boundPort == entry.Value);
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static bool TryReadEvent(string line, Dictionary<string, int> expectedPorts, out HoneypotEvent entry)
    {
        entry = null!;
        try
        {
            using var message = JsonDocument.Parse(line);
            var root = message.RootElement;
            var candidate = HasType(root, "event") && root.TryGetProperty("event", out var payload)
                ? payload.Deserialize<HoneypotEvent>(JsonOptions)
                : null;
            if (candidate is null || candidate.SchemaVersion != HoneypotEvent.CurrentSchemaVersion ||
                !expectedPorts.ContainsKey(candidate.Service.ToString()) ||
                !IPEndPoint.TryParse(candidate.PeerAddress, out var peer) || !IPAddress.IsLoopback(peer.Address) ||
                !ProtocolClassifier.IsKnownInteraction(candidate))
            {
                return false;
            }

            entry = candidate with { PeerAddress = peer.ToString() };
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static bool HasType(JsonElement message, string type) =>
        message.ValueKind == JsonValueKind.Object && message.TryGetProperty("type", out var item) &&
        item.ValueKind == JsonValueKind.String && item.ValueEquals(type);

    private static void KillWorker(Process process)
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
            // The worker exited between the check and kill.
        }
    }

    private ProcessStartInfo? ResolveWorkerLaunch()
    {
        var beside = Path.Combine(AppContext.BaseDirectory, "Honeypot.Worker.exe");
        var development = Path.GetFullPath(Path.Combine(
            contentRoot, "..", "Honeypot.Worker", "bin", "Release", "net10.0", "Honeypot.Worker.dll"));
        var packaged = File.Exists(beside);
        if (!packaged && !File.Exists(development))
        {
            return null;
        }

        var launch = new ProcessStartInfo
        {
            FileName = packaged ? beside : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe"),
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        if (!packaged)
        {
            launch.ArgumentList.Add("exec");
            launch.ArgumentList.Add(development);
        }

        return launch;
    }
}
