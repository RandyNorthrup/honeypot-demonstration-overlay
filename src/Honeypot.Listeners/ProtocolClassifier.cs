using Honeypot.Core;

namespace Honeypot.Listeners;

/// <summary>Recognizes bounded protocol interactions and returns fixed labels.</summary>
public static class ProtocolClassifier
{
    private const string SshVersion = "SSH-VERSION";
    private const string FtpUser = "FTP-USER";
    private const string FtpPass = "FTP-PASS";
    private const string FtpCommand = "FTP-COMMAND";
    private const string HttpRequest = "HTTP-REQUEST";
    private const string RdpNegotiate = "RDP-NEGOTIATE";
    private const string SmbNegotiate = "SMB-NEGOTIATE";

    /// <summary>An HTTP login request.</summary>
    public const string HttpLogin = "HTTP-LOGIN";

    /// <summary>Checks whether the label belongs to the event's service and kind.</summary>
    public static bool IsKnownInteraction(HoneypotEvent entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        return entry.Kind switch
        {
            HoneypotEventKind.Connection => entry.Interaction == "connect",
            HoneypotEventKind.Attempt => entry.Service switch
            {
                HoneypotService.Ssh => entry.Interaction == SshVersion,
                HoneypotService.Ftp => entry.Interaction is FtpUser or FtpPass or FtpCommand,
                HoneypotService.Http => entry.Interaction is HttpRequest or HttpLogin,
                HoneypotService.Rdp => entry.Interaction == RdpNegotiate,
                HoneypotService.Smb => entry.Interaction == SmbNegotiate,
                _ => false,
            },
            _ => false,
        };
    }

    /// <summary>SSH version exchange.</summary>
    public static string? ClassifySsh(string line)
    {
        ArgumentNullException.ThrowIfNull(line);
        return line.StartsWith("SSH-", StringComparison.Ordinal) && line.Length > "SSH-".Length ? SshVersion : null;
    }

    /// <summary>FTP commands are identified by verb. Arguments are discarded.</summary>
    public static string? ClassifyFtpLine(string line)
    {
        ArgumentNullException.ThrowIfNull(line);
        var verb = line.Split(' ', 2)[0];
        if (verb.Length is < 3 or > 4 || !verb.All(char.IsAsciiLetter))
        {
            return null;
        }

        return verb.ToUpperInvariant() switch
        {
            "USER" => FtpUser,
            "PASS" => FtpPass,
            _ => FtpCommand,
        };
    }

    /// <summary>Classifies a complete HTTP request line. Headers and body are unnecessary.</summary>
    public static string? ClassifyHttp(string line)
    {
        ArgumentNullException.ThrowIfNull(line);
        var parts = line.Split(' ');
        if (parts.Length != 3 || !parts[1].StartsWith('/') || parts[2] is not ("HTTP/1.0" or "HTTP/1.1") ||
            parts[0].Length == 0 || !parts[0].All(char.IsAsciiLetterUpper))
        {
            return null;
        }

        return parts[0] == "POST" && parts[1].Split('?', 2)[0] == "/login" ? HttpLogin : HttpRequest;
    }

    /// <summary>Recognizes an X.224 connection request.</summary>
    public static string? ClassifyRdp(ReadOnlySpan<byte> data) =>
        data.Length >= 11 && data[0] == 0x03 && data[1] == 0x00 && data[5] == 0xE0
            ? RdpNegotiate
            : null;

    /// <summary>Recognizes an SMB1 or SMB2 negotiate command.</summary>
    public static string? ClassifySmb(ReadOnlySpan<byte> data)
    {
        if (data.Length >= 4 && data[0] == 0)
        {
            data = data[4..];
        }

        if (data.Length >= 5 && data[1..4].SequenceEqual("SMB"u8) &&
            ((data[0] == 0xFF && data[4] == 0x72) ||
             (data[0] == 0xFE && data.Length >= 14 && data[4] == 0x40 && data[5] == 0 && data[12] == 0 && data[13] == 0)))
        {
            return SmbNegotiate;
        }

        return null;
    }
}
