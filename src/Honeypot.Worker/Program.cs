using System.Text.Json;
using Honeypot.Core;
using Honeypot.Listeners;

var jsonOptions = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
var defaults = DefaultPorts.Local();
var ports = new Dictionary<HoneypotService, int>();
foreach (var arg in args)
{
    if (!Enum.TryParse<HoneypotService>(arg, out var service) ||
        !defaults.TryGetValue(service, out var port) || !ports.TryAdd(service, port))
    {
        await Console.Error.WriteLineAsync("Invalid worker service selection.").ConfigureAwait(false);
        return 2;
    }
}

if (ports.Count == 0)
{
    await Console.Error.WriteLineAsync("Select at least one worker service.").ConfigureAwait(false);
    return 2;
}

Task Emit(HoneypotEvent honeypotEvent)
{
    Console.WriteLine(JsonSerializer.Serialize(new { type = "event", @event = honeypotEvent }, jsonOptions));
    return Task.CompletedTask;
}

var engine = new ListenerEngine(ports, Emit);
await using var disposal = engine.ConfigureAwait(false);
try
{
    engine.Start(() => Console.WriteLine(JsonSerializer.Serialize(new
    {
        type = "ready",
        identity = $"{Environment.MachineName}\\{Environment.UserName}",
        ports = engine.BoundPorts.ToDictionary(pair => pair.Key.ToString(), pair => pair.Value, StringComparer.Ordinal),
    }, jsonOptions)));
}
catch (System.Net.Sockets.SocketException)
{
    await Console.Error.WriteLineAsync("A selected listener port is unavailable.").ConfigureAwait(false);
    return 2;
}

// The supervisor owns the writing end. Closing it also shuts down an orphaned worker.
var parent = Console.In.ReadLineAsync();
var completed = await Task.WhenAny(parent, engine.Completion).ConfigureAwait(false);
return completed == parent ? 0 : 3;
