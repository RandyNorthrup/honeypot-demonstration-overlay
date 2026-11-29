using Honeypot.Tunnel;

namespace Honeypot.Tests;

public sealed class TunnelTests
{
    [Fact]
    public void EndpointParserFindsRelayAssignments()
    {
        Assert.Equal("serveo.net:12345", SshReverseTunnelProvider.ParseEndpoint("Forwarding TCP connections from serveo.net:12345"));
        Assert.Null(SshReverseTunnelProvider.ParseEndpoint("Connecting to relay, please wait"));
        Assert.Null(SshReverseTunnelProvider.ParseEndpoint(null));
        Assert.Null(SshReverseTunnelProvider.ParseEndpoint(string.Empty));
        Assert.Equal("bore.pub:54321", BoreTunnelProvider.ParseEndpoint("INFO bore_cli: listening at bore.pub:54321"));
        Assert.Null(BoreTunnelProvider.ParseEndpoint("INFO bore_cli: connecting"));
    }

    [Fact]
    public async Task NewProviderStartsOfflineNotOnline()
    {
        using var provider = new SshReverseTunnelProvider();

        Assert.Equal(TunnelState.Offline, provider.Status.State);
        await provider.StopAsync();
        Assert.Equal(TunnelState.Offline, provider.Status.State);
    }
}
