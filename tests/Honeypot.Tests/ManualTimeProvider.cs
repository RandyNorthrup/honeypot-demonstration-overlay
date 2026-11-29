namespace Honeypot.Tests;

/// <summary>Deterministic time source for timer tests.</summary>
internal sealed class ManualTimeProvider : TimeProvider
{
    private DateTimeOffset _utcNow = new(2026, 11, 28, 12, 0, 0, TimeSpan.Zero);
    private long _timestamp;

    public override DateTimeOffset GetUtcNow() => _utcNow;
    public override long TimestampFrequency => TimeSpan.TicksPerSecond;
    public override long GetTimestamp() => _timestamp;

    public void Advance(TimeSpan amount)
    {
        _utcNow += amount;
        _timestamp += amount.Ticks;
    }

    public void JumpWallClock(TimeSpan amount) => _utcNow += amount;
}
