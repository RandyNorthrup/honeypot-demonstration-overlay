namespace Honeypot.Core;

/// <summary>Lifecycle state of the session timer.</summary>
public enum SessionTimerState
{
    /// <summary>Not running. Elapsed is retained until reset or a new start.</summary>
    Idle,

    /// <summary>Elapsed time is accruing.</summary>
    Running,

    /// <summary>Elapsed time is frozen and can resume.</summary>
    Paused,
}

/// <summary>
/// Elapsed-time state machine for one demonstration session. Time comes from an
/// injectable <see cref="TimeProvider"/> so tests control it exactly.
/// Illegal transitions throw <see cref="InvalidOperationException"/>.
/// </summary>
public sealed class SessionTimer
{
    private readonly TimeProvider _timeProvider;
    private TimeSpan _accumulated;
    private long _runningSince;

    /// <summary>Creates a timer driven by the given time provider.</summary>
    public SessionTimer(TimeProvider timeProvider)
    {
        ArgumentNullException.ThrowIfNull(timeProvider);
        _timeProvider = timeProvider;
    }

    /// <summary>Current lifecycle state.</summary>
    public SessionTimerState State { get; private set; } = SessionTimerState.Idle;

    /// <summary>Elapsed session time at this instant.</summary>
    public TimeSpan Elapsed =>
        State == SessionTimerState.Running
            ? _accumulated + _timeProvider.GetElapsedTime(_runningSince)
            : _accumulated;

    /// <summary>Begins a new session from zero. Valid only from Idle.</summary>
    public void StartNew()
    {
        EnsureState(SessionTimerState.Idle, nameof(StartNew));
        _accumulated = TimeSpan.Zero;
        _runningSince = _timeProvider.GetTimestamp();
        State = SessionTimerState.Running;
    }

    /// <summary>Freezes accruing time. Valid only from Running.</summary>
    public void Pause()
    {
        EnsureState(SessionTimerState.Running, nameof(Pause));
        _accumulated = Elapsed;
        State = SessionTimerState.Paused;
    }

    /// <summary>Resumes accruing time. Valid only from Paused.</summary>
    public void Resume()
    {
        EnsureState(SessionTimerState.Paused, nameof(Resume));
        _runningSince = _timeProvider.GetTimestamp();
        State = SessionTimerState.Running;
    }

    /// <summary>Stops the timer and retains elapsed time for display. Valid from Running or Paused.</summary>
    public void Stop()
    {
        if (State == SessionTimerState.Idle)
        {
            throw new InvalidOperationException("Cannot stop a session that is not running.");
        }

        _accumulated = Elapsed;
        State = SessionTimerState.Idle;
    }

    /// <summary>Returns to Idle and zeroes elapsed time. Valid from any state.</summary>
    public void Reset()
    {
        _accumulated = TimeSpan.Zero;
        State = SessionTimerState.Idle;
    }

    private void EnsureState(SessionTimerState expected, string operation)
    {
        if (State != expected)
        {
            throw new InvalidOperationException(
                $"Cannot {operation} while the session timer is {State}.");
        }
    }
}
