namespace Honeypot.Core;

/// <summary>Whether an event is a bare arrival or an interaction beyond arrival.</summary>
public enum HoneypotEventKind
{
    /// <summary>An accepted inbound arrival with no further interaction yet.</summary>
    Connection,

    /// <summary>An interaction beyond arrival, such as a login try or probe.</summary>
    Attempt,
}

/// <summary>
/// One logged honeypot event. Every string field is attacker-controlled and
/// untrusted; display code must pass each field through
/// <see cref="TextEncoder.EncodeForHtml"/> before placing it in HTML.
/// </summary>
public sealed record HoneypotEvent
{
    /// <summary>Current event schema version written by this build.</summary>
    public const int CurrentSchemaVersion = 2;

    /// <summary>Schema version of this event payload.</summary>
    public required int SchemaVersion { get; init; }

    /// <summary>UTC time the event was observed.</summary>
    public required DateTimeOffset TimestampUtc { get; init; }

    /// <summary>Fake service the event arrived on.</summary>
    public required HoneypotService Service { get; init; }

    /// <summary>Whether this event counts as a connection or an attempt.</summary>
    public required HoneypotEventKind Kind { get; init; }

    /// <summary>Peer address as reported by the listener. Untrusted.</summary>
    public required string PeerAddress { get; init; }

    /// <summary>Short interaction summary, for example an FTP verb. Untrusted.</summary>
    public required string Interaction { get; init; }

    /// <summary>Creates a connection event, validating the fields every count depends on.</summary>
    public static HoneypotEvent CreateConnection(
        DateTimeOffset timestampUtc, HoneypotService service, string peerAddress)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(peerAddress);
        return new HoneypotEvent
        {
            SchemaVersion = CurrentSchemaVersion,
            TimestampUtc = timestampUtc,
            Service = service,
            Kind = HoneypotEventKind.Connection,
            PeerAddress = peerAddress,
            Interaction = "connect",
        };
    }

    /// <summary>Creates an attempt event, validating the fields every count depends on.</summary>
    public static HoneypotEvent CreateAttempt(
        DateTimeOffset timestampUtc,
        HoneypotService service,
        string peerAddress,
        string interaction)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(peerAddress);
        ArgumentException.ThrowIfNullOrWhiteSpace(interaction);
        return new HoneypotEvent
        {
            SchemaVersion = CurrentSchemaVersion,
            TimestampUtc = timestampUtc,
            Service = service,
            Kind = HoneypotEventKind.Attempt,
            PeerAddress = peerAddress,
            Interaction = interaction,
        };
    }
}
