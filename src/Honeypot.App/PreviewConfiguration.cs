using System.Text.Json;

namespace Honeypot.App;

/// <summary>Validates local-preview configuration before any worker can bind a socket.</summary>
internal sealed class PreviewConfiguration(string? startBlock)
{
    internal string? StartBlock { get; } = startBlock;
    internal string Detail => StartBlock ?? "Local preview. Public tunnel off.";

    internal static PreviewConfiguration Load(string contentRoot)
    {
        var path = Path.Combine(contentRoot, "honeypot.json");
        try
        {
            using var file = File.OpenRead(path);
            using var document = JsonDocument.Parse(file);
            var options = document.RootElement;
            if (options.ValueKind != JsonValueKind.Object)
            {
                return new("Invalid honeypot.json. Start blocked.");
            }

            if (options.TryGetProperty("useTunnel", out var tunnel) && tunnel.GetBoolean())
            {
                return new("Public tunnel blocked. Windows worker isolation is unverified.");
            }

            return options.TryGetProperty("requireSandbox", out var sandbox) && sandbox.GetBoolean()
                ? new("Sandbox required, but this build has no verified sandbox launcher. Start blocked.")
                : new(null);
        }
        catch (FileNotFoundException)
        {
            return new(null);
        }
        catch (Exception exception) when (exception is JsonException or InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            return new("Invalid or unreadable honeypot.json. Start blocked.");
        }
    }
}
