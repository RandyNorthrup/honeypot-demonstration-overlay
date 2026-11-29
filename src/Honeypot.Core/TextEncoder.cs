using System.Net;

namespace Honeypot.Core;

/// <summary>
/// The single place attacker-controlled text is made safe for HTML display.
/// Every honeypot string shown on the dashboard or overlay passes through here.
/// </summary>
public static class TextEncoder
{
    /// <summary>HTML-encodes an untrusted value; null and empty become empty.</summary>
    public static string EncodeForHtml(string? value) =>
        string.IsNullOrEmpty(value) ? string.Empty : WebUtility.HtmlEncode(value);
}
