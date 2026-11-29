using Honeypot.Core;

namespace Honeypot.Tunnel;

/// <summary>Lifecycle state of the internet exposure path.</summary>
public enum TunnelState
{
    /// <summary>No tunnel requested or running.</summary>
    Offline,

    /// <summary>Tunnel processes launched, no public endpoint confirmed yet.</summary>
    Connecting,

    /// <summary>At least one public endpoint was reported by the provider.</summary>
    Online,

    /// <summary>Provider failed. Detail carries its words, never a success claim.</summary>
    Failed,
}

/// <summary>Immutable tunnel status shown verbatim on both displays.</summary>
public sealed record TunnelStatus(
    TunnelState State,
    string Detail,
    IReadOnlyDictionary<string, string> Endpoints);

/// <summary>
/// Carries localhost listener ports to the public internet with no account and
/// no router changes. Implementations must report Online only after the
/// provider confirms a public endpoint, never on process launch alone.
/// </summary>
public interface ITunnelProvider
{
    /// <summary>Short provider name for display.</summary>
    string Name { get; }

    /// <summary>Current status snapshot.</summary>
    TunnelStatus Status { get; }

    /// <summary>Starts tunnels for the given local ports and returns the latest status.</summary>
    Task<TunnelStatus> StartAsync(IReadOnlyDictionary<HoneypotService, int> localPorts, CancellationToken cancellationToken);

    /// <summary>Stops every tunnel process and returns to Offline.</summary>
    Task StopAsync();
}
