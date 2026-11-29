using Honeypot.Core;

namespace Honeypot.Tests;

public sealed class TextEncoderTests
{
    [Fact]
    public void ScriptPayloadRendersInert()
    {
        var encoded = TextEncoder.EncodeForHtml("<script>alert(1)</script>");

        Assert.DoesNotContain("<script>", encoded, StringComparison.Ordinal);
        Assert.Contains("&lt;script&gt;", encoded, StringComparison.Ordinal);
    }

    [Fact]
    public void NullAndEmptyBecomeEmpty()
    {
        Assert.Equal(string.Empty, TextEncoder.EncodeForHtml(null));
        Assert.Equal(string.Empty, TextEncoder.EncodeForHtml(string.Empty));
    }

    [Fact]
    public void PlainTextPassesThroughReadable()
    {
        Assert.Equal("admin", TextEncoder.EncodeForHtml("admin"));
    }
}
