namespace Honeypot.Core;

/// <summary>Immutable view of everything both displays must agree on.</summary>
public sealed record SessionSnapshot(
    SessionTimerState TimerState,
    TimeSpan Elapsed,
    long TotalConnections,
    long TotalAttempts,
    IReadOnlyDictionary<HoneypotService, ServiceCounts> ByService,
    IReadOnlyList<HoneypotEvent> RecentEvents);

/// <summary>Connection and attempt totals for one fake service.</summary>
public sealed record ServiceCounts(long Connections, long Attempts);

/// <summary>
/// One demonstration session: timer, counters, and the log-first counting rule.
/// An event moves a counter only after the log sink accepts it; a sink failure
/// leaves every counter unchanged and surfaces as an exception. Thread-safe.
/// </summary>
public sealed class Session
{
    private const int RecentEventLimit = 12;
    private readonly object _gate = new();
    private readonly Action<HoneypotEvent> _logSink;
    private readonly Dictionary<HoneypotService, ServiceCounts> _byService = [];
    private readonly Queue<HoneypotEvent> _recentEvents = new(RecentEventLimit);
    private long _totalConnections;
    private long _totalAttempts;

    /// <summary>Creates a session whose events are appended through the log sink.</summary>
    public Session(TimeProvider timeProvider, Action<HoneypotEvent> logSink)
    {
        ArgumentNullException.ThrowIfNull(logSink);
        Timer = new SessionTimer(timeProvider);
        _logSink = logSink;
        foreach (var service in Enum.GetValues<HoneypotService>())
        {
            _byService[service] = new ServiceCounts(0, 0);
        }
    }

    private SessionTimer Timer { get; }

    /// <summary>Begins a new session from zero and zeroes all counters.</summary>
    public void StartNew()
    {
        lock (_gate)
        {
            Timer.StartNew();
            ZeroCounters();
        }
    }

    /// <summary>Freezes the timer; counters keep their values.</summary>
    public void Pause()
    {
        lock (_gate)
        {
            Timer.Pause();
        }
    }

    /// <summary>Resumes a paused session.</summary>
    public void Resume()
    {
        lock (_gate)
        {
            Timer.Resume();
        }
    }

    /// <summary>Stops the timer, retaining elapsed time and counters for display.</summary>
    public void Stop()
    {
        lock (_gate)
        {
            Timer.Stop();
        }
    }

    /// <summary>Zeroes timer, counters, and the recent-event feed.</summary>
    public void Reset()
    {
        lock (_gate)
        {
            Timer.Reset();
            ZeroCounters();
        }
    }

    /// <summary>
    /// Logs an event, then counts it. The log sink runs first; if it throws,
    /// no counter changes. Valid in any timer state so late events still count
    /// as evidence, though listeners only emit while running.
    /// </summary>
    public void RecordEvent(HoneypotEvent honeypotEvent)
    {
        ArgumentNullException.ThrowIfNull(honeypotEvent);
        lock (_gate)
        {
            var current = _byService[honeypotEvent.Service];
            if (honeypotEvent.SchemaVersion != HoneypotEvent.CurrentSchemaVersion || !Enum.IsDefined(honeypotEvent.Kind))
            {
                throw new ArgumentException("Unsupported event schema or kind.", nameof(honeypotEvent));
            }

            _logSink(honeypotEvent);
            if (honeypotEvent.Kind == HoneypotEventKind.Connection)
            {
                _totalConnections++;
                _byService[honeypotEvent.Service] = current with { Connections = current.Connections + 1 };
            }
            else
            {
                _totalAttempts++;
                _byService[honeypotEvent.Service] = current with { Attempts = current.Attempts + 1 };
            }

            if (_recentEvents.Count == RecentEventLimit)
            {
                _recentEvents.Dequeue();
            }

            _recentEvents.Enqueue(honeypotEvent);
        }
    }

    /// <summary>Returns the single snapshot both views render from.</summary>
    public SessionSnapshot Snapshot()
    {
        lock (_gate)
        {
            return new SessionSnapshot(
                Timer.State,
                Timer.Elapsed,
                _totalConnections,
                _totalAttempts,
                new Dictionary<HoneypotService, ServiceCounts>(_byService),
                _recentEvents.ToArray());
        }
    }

    private void ZeroCounters()
    {
        _totalConnections = 0;
        _totalAttempts = 0;
        _recentEvents.Clear();
        foreach (var service in Enum.GetValues<HoneypotService>())
        {
            _byService[service] = new ServiceCounts(0, 0);
        }
    }
}
