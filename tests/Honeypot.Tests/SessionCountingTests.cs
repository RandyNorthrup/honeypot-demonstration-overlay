using Honeypot.Core;

namespace Honeypot.Tests;

public sealed class SessionCountingTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 28, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void ConnectionsAndAttemptsTallySeparatelyAndPerService()
    {
        var session = new Session(new ManualTimeProvider(), _ => { });

        session.RecordEvent(HoneypotEvent.CreateConnection(Now, HoneypotService.Ssh, "203.0.113.7"));
        session.RecordEvent(HoneypotEvent.CreateAttempt(Now, HoneypotService.Ssh, "203.0.113.7", "SSH-VERSION"));
        session.RecordEvent(HoneypotEvent.CreateConnection(Now, HoneypotService.Http, "198.51.100.3"));

        var snapshot = session.Snapshot();

        Assert.Equal(2, snapshot.TotalConnections);
        Assert.Equal(1, snapshot.TotalAttempts);
        Assert.Equal(1, snapshot.ByService[HoneypotService.Ssh].Connections);
        Assert.Equal(1, snapshot.ByService[HoneypotService.Ssh].Attempts);
        Assert.Equal(1, snapshot.ByService[HoneypotService.Http].Connections);
        Assert.Equal(0, snapshot.ByService[HoneypotService.Ftp].Attempts);
    }

    [Fact]
    public void EventIsLoggedBeforeItsCounterMoves()
    {
        Session? session = null;
        long connectionsSeenByLog = -1;
        session = new Session(new ManualTimeProvider(), _ =>
        {
            connectionsSeenByLog = session!.Snapshot().TotalConnections;
        });

        session.RecordEvent(HoneypotEvent.CreateConnection(Now, HoneypotService.Ftp, "192.0.2.9"));

        Assert.Equal(0, connectionsSeenByLog);
        Assert.Equal(1, session.Snapshot().TotalConnections);
    }

    [Fact]
    public void LogFailureLeavesEveryCounterUnchanged()
    {
        var session = new Session(
            new ManualTimeProvider(),
            _ => throw new IOException("disk full (test)"));

        Assert.Throws<IOException>(
            () => session.RecordEvent(HoneypotEvent.CreateConnection(Now, HoneypotService.Rdp, "192.0.2.10")));

        var snapshot = session.Snapshot();
        Assert.Equal(0, snapshot.TotalConnections);
        Assert.Equal(0, snapshot.TotalAttempts);
        Assert.Empty(snapshot.RecentEvents);
    }

    [Fact]
    public void ResetZeroesCountersAndStartNewAlsoZeroes()
    {
        var session = new Session(new ManualTimeProvider(), _ => { });
        session.RecordEvent(HoneypotEvent.CreateConnection(Now, HoneypotService.Smb, "192.0.2.11"));

        session.Reset();
        Assert.Equal(0, session.Snapshot().TotalConnections);

        session.RecordEvent(HoneypotEvent.CreateAttempt(Now, HoneypotService.Smb, "192.0.2.11", "negotiate"));
        session.StartNew();

        var snapshot = session.Snapshot();
        Assert.Equal(0, snapshot.TotalAttempts);
        Assert.Equal(SessionTimerState.Running, snapshot.TimerState);
    }
}
