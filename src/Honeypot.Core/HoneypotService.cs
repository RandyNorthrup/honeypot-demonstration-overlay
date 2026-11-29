namespace Honeypot.Core;

/// <summary>Fake services the honeypot pretends to offer. None grants real access.</summary>
public enum HoneypotService
{
    /// <summary>Fake SSH banner and auth endpoint.</summary>
    Ssh,

    /// <summary>Fake RDP negotiation endpoint.</summary>
    Rdp,

    /// <summary>Fake SMB negotiation endpoint.</summary>
    Smb,

    /// <summary>Fake HTTP login page.</summary>
    Http,

    /// <summary>Fake FTP banner and login endpoint.</summary>
    Ftp,
}
