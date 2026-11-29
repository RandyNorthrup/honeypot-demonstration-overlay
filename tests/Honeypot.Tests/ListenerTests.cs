using System.Collections.Concurrent;
using System.Net.Sockets;
using System.Text;
using Honeypot.Core;
using Honeypot.Listeners;

namespace Honeypot.Tests;

public sealed class ListenerTests
{
    private static readonly string[] FtpLoginLabels = ["FTP-USER", "FTP-PASS"];

    [Fact]
    public void ClassifiersFollowCountingRules()
    {
        Assert.Equal("SSH-VERSION", ProtocolClassifier.ClassifySsh("SSH-2.0-Probe"));
        Assert.Null(ProtocolClassifier.ClassifySsh("hello"));
        Assert.Equal("FTP-USER", ProtocolClassifier.ClassifyFtpLine("USER example-user"));
        Assert.Equal("FTP-COMMAND", ProtocolClassifier.ClassifyFtpLine("RETR example.txt"));

        Assert.Equal("HTTP-LOGIN", ProtocolClassifier.ClassifyHttp("POST /login HTTP/1.1"));
        Assert.Equal("HTTP-REQUEST", ProtocolClassifier.ClassifyHttp("GET / HTTP/1.1"));
        Assert.Null(ProtocolClassifier.ClassifyHttp("arbitrary bytes"));

        Assert.NotNull(ProtocolClassifier.ClassifyRdp([0x03, 0x00, 0x00, 0x0B, 0x06, 0xE0, 0x00, 0x00, 0x12, 0x34, 0x00]));
        Assert.Null(ProtocolClassifier.ClassifyRdp([0x01, 0x02, 0x03]));
        Assert.NotNull(ProtocolClassifier.ClassifySmb([0xFF, 0x53, 0x4D, 0x42, 0x72]));
        Assert.Null(ProtocolClassifier.ClassifySmb([0xFF, 0x53, 0x4D, 0x42, 0x73]));
        Assert.Null(ProtocolClassifier.ClassifySmb([0x00, 0x01, 0x02, 0x03]));
    }

    [Fact]
    public async Task FtpNeverAcceptsLoginButCountsTheAttempt()
    {
        var events = new ConcurrentQueue<HoneypotEvent>();
        var engine = await StartEngineAsync(events).ConfigureAwait(true);
        await using var disposal = engine.ConfigureAwait(true);
        var port = engine.BoundPorts[HoneypotService.Ftp];

        using var client = new TcpClient();
        await client.ConnectAsync("127.0.0.1", port);
        var stream = client.GetStream();
        Assert.Contains("220", await ReadLineAsync(stream), StringComparison.Ordinal);
        await WriteAsync(stream, "USER example-user\r\n");
        Assert.Contains("331", await ReadLineAsync(stream), StringComparison.Ordinal);
        await WriteAsync(stream, "PASS example-value\r\n");
        var verdict = await ReadLineAsync(stream);

        Assert.Contains("530", verdict, StringComparison.Ordinal);
        Assert.DoesNotContain("230", verdict, StringComparison.Ordinal);
        await WaitForAsync(() => events.Count(e => e.Kind == HoneypotEventKind.Attempt) == 2);
        Assert.Equal(FtpLoginLabels, events.Where(e => e.Kind == HoneypotEventKind.Attempt).Select(e => e.Interaction));
        Assert.Contains(events, e => e.Kind == HoneypotEventKind.Connection && e.Service == HoneypotService.Ftp);
    }

    [Fact]
    public async Task HttpRespondsPassivelyToOneRequest()
    {
        var events = new ConcurrentQueue<HoneypotEvent>();
        var engine = await StartEngineAsync(events).ConfigureAwait(true);
        await using var disposal = engine.ConfigureAwait(true);

        using var client = new TcpClient();
        await client.ConnectAsync("127.0.0.1", engine.BoundPorts[HoneypotService.Http]);
        await WaitForAsync(() => !events.IsEmpty);
        Assert.Equal(HoneypotEventKind.Connection, Assert.Single(events).Kind);

        var stream = client.GetStream();
        await WriteAsync(stream, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        var response = (await ReadAllAsync(stream)).Split("\r\n\r\n", 2);
        Assert.Equal(2, response.Length);
        Assert.StartsWith("HTTP/1.1 404 Not Found", response[0], StringComparison.Ordinal);
        Assert.Empty(response[1]);

        Assert.Equal(2, events.Count);
        var attempt = Assert.Single(events, entry => entry.Kind == HoneypotEventKind.Attempt);
        Assert.Equal("HTTP-REQUEST", attempt.Interaction);
    }

    [Fact]
    public async Task FragmentedHttpLoginAlwaysFailsAndDiscardsSubmittedValues()
    {
        var events = new ConcurrentQueue<HoneypotEvent>();
        var engine = await StartEngineAsync(events).ConfigureAwait(true);
        await using var disposal = engine.ConfigureAwait(true);
        var port = engine.BoundPorts[HoneypotService.Http];

        using var client = new TcpClient();
        await client.ConnectAsync("127.0.0.1", port);
        var stream = client.GetStream();
        const string exampleValue = "example-login-value";
        const string body = "username=example-user&password=" + exampleValue;
        await WriteAsync(stream, "POST ");
        await WriteAsync(stream, $"/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n{body}");
        var response = await ReadAllAsync(stream);

        Assert.Contains("403 Forbidden", response, StringComparison.Ordinal);
        Assert.DoesNotContain(exampleValue, response, StringComparison.Ordinal);
        await WaitForAsync(() => events.Any(e => e.Kind == HoneypotEventKind.Attempt));
        var entry = events.Single(e => e.Kind == HoneypotEventKind.Attempt);
        Assert.Equal("HTTP-LOGIN", entry.Interaction);
        Assert.DoesNotContain(exampleValue, System.Text.Json.JsonSerializer.Serialize(entry), StringComparison.Ordinal);
    }

    [Fact]
    public async Task SshRdpAndSmbGiveNoAccessButCountProbes()
    {
        var events = new ConcurrentQueue<HoneypotEvent>();
        var engine = await StartEngineAsync(events).ConfigureAwait(true);
        await using var disposal = engine.ConfigureAwait(true);

        using (var ssh = new TcpClient())
        {
            await ssh.ConnectAsync("127.0.0.1", engine.BoundPorts[HoneypotService.Ssh]);
            var stream = ssh.GetStream();
            Assert.Contains("SSH-", await ReadLineAsync(stream), StringComparison.Ordinal);
            await WriteAsync(stream, "SSH-2.0-TestClient\r\n");
            await WaitForAsync(() => events.Any(e => e.Service == HoneypotService.Ssh && e.Kind == HoneypotEventKind.Attempt));
        }

        using (var rdp = new TcpClient())
        {
            await rdp.ConnectAsync("127.0.0.1", engine.BoundPorts[HoneypotService.Rdp]);
            var stream = rdp.GetStream();
            await stream.WriteAsync(new byte[] { 0x03, 0x00, 0x00, 0x0B, 0x06, 0xE0, 0x00, 0x00, 0x12, 0x34, 0x00 });
            var reply = new byte[19];
            var read = await stream.ReadAsync(reply);
            Assert.True(read > 0);
            Assert.Equal(0x03, reply[0]);
            await WaitForAsync(() => events.Any(e => e.Service == HoneypotService.Rdp && e.Kind == HoneypotEventKind.Attempt));
        }

        using (var smb = new TcpClient())
        {
            await smb.ConnectAsync("127.0.0.1", engine.BoundPorts[HoneypotService.Smb]);
            var stream = smb.GetStream();
            await stream.WriteAsync(new byte[] { 0xFF, 0x53, 0x4D, 0x42, 0x72 });
            await WaitForAsync(() => events.Any(e => e.Service == HoneypotService.Smb && e.Kind == HoneypotEventKind.Attempt));
        }

        Assert.Equal(3, events.Count(e => e.Kind == HoneypotEventKind.Attempt));
        Assert.True(events.Count(e => e.Kind == HoneypotEventKind.Connection) >= 3);
    }

    private static Task<ListenerEngine> StartEngineAsync(ConcurrentQueue<HoneypotEvent> events)
    {
        var ports = DefaultPorts.Local().ToDictionary(pair => pair.Key, _ => 0);
        var engine = new ListenerEngine(ports, honeypotEvent =>
        {
            events.Enqueue(honeypotEvent);
            return Task.CompletedTask;
        });
        engine.Start();
        return Task.FromResult(engine);
    }

    private static async Task WriteAsync(NetworkStream stream, string text) =>
        await stream.WriteAsync(Encoding.ASCII.GetBytes(text)).ConfigureAwait(false);

    private static async Task<string> ReadLineAsync(NetworkStream stream)
    {
        var bytes = new List<byte>();
        var single = new byte[1];
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        while (bytes.Count < 4096)
        {
            var read = await stream.ReadAsync(single.AsMemory(0, 1), timeout.Token).ConfigureAwait(false);
            if (read == 0 || single[0] == (byte)'\n')
            {
                break;
            }

            bytes.Add(single[0]);
        }

        return Encoding.ASCII.GetString([.. bytes]);
    }

    private static async Task<string> ReadAllAsync(NetworkStream stream)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var buffer = new MemoryStream();
        await stream.CopyToAsync(buffer, timeout.Token).ConfigureAwait(false);
        return Encoding.ASCII.GetString(buffer.ToArray());
    }

    private static async Task WaitForAsync(Func<bool> condition)
    {
        for (var waited = 0; waited < 50 && !condition(); waited++)
        {
            await Task.Delay(50).ConfigureAwait(false);
        }

        Assert.True(condition());
    }
}
