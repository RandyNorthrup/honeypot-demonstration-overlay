using Honeypot.Core;

namespace Honeypot.Tests;

public sealed class SessionTimerTests
{
    [Fact]
    public void ElapsedTimeIgnoresWallClockJumps()
    {
        var clock = new ManualTimeProvider();
        var timer = new SessionTimer(clock);
        timer.StartNew();
        clock.Advance(TimeSpan.FromSeconds(3));
        clock.JumpWallClock(TimeSpan.FromHours(-1));

        Assert.Equal(TimeSpan.FromSeconds(3), timer.Elapsed);
    }

    [Fact]
    public void ElapsedAccruesOnlyWhileRunning()
    {
        var clock = new ManualTimeProvider();
        var timer = new SessionTimer(clock);

        timer.StartNew();
        clock.Advance(TimeSpan.FromSeconds(90));

        Assert.Equal(TimeSpan.FromSeconds(90), timer.Elapsed);
        Assert.Equal(SessionTimerState.Running, timer.State);
    }

    [Fact]
    public void PauseFreezesElapsedAndResumeContinues()
    {
        var clock = new ManualTimeProvider();
        var timer = new SessionTimer(clock);

        timer.StartNew();
        clock.Advance(TimeSpan.FromMinutes(2));
        timer.Pause();
        clock.Advance(TimeSpan.FromMinutes(10));

        Assert.Equal(TimeSpan.FromMinutes(2), timer.Elapsed);

        timer.Resume();
        clock.Advance(TimeSpan.FromSeconds(30));

        Assert.Equal(TimeSpan.FromMinutes(2) + TimeSpan.FromSeconds(30), timer.Elapsed);
    }

    [Fact]
    public void StopRetainsElapsedAndResetZeroes()
    {
        var clock = new ManualTimeProvider();
        var timer = new SessionTimer(clock);

        timer.StartNew();
        clock.Advance(TimeSpan.FromMinutes(5));
        timer.Stop();

        Assert.Equal(SessionTimerState.Idle, timer.State);
        Assert.Equal(TimeSpan.FromMinutes(5), timer.Elapsed);

        timer.Reset();

        Assert.Equal(TimeSpan.Zero, timer.Elapsed);
    }

    [Fact]
    public void IllegalTransitionsThrow()
    {
        var timer = new SessionTimer(new ManualTimeProvider());

        Assert.Throws<InvalidOperationException>(timer.Pause);
        Assert.Throws<InvalidOperationException>(timer.Resume);
        Assert.Throws<InvalidOperationException>(timer.Stop);

        timer.StartNew();

        Assert.Throws<InvalidOperationException>(timer.StartNew);
        Assert.Throws<InvalidOperationException>(timer.Resume);
    }
}
