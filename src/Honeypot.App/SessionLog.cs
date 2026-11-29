using System.Globalization;
using System.Text;
using System.Text.Json;
using Honeypot.Core;

namespace Honeypot.App;

/// <summary>Stores each take separately and caps its size before another event can count.</summary>
internal sealed class SessionLog(string directory)
{
    internal static readonly JsonSerializerOptions JsonOptions = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
    private const long MaxBytes = 8 * 1024 * 1024;
    private readonly object _gate = new();
    private string? _path;
    private string? _issue;

    internal (bool Available, string? Issue) Status
    {
        get
        {
            lock (_gate)
            {
                return (_path is not null, _issue);
            }
        }
    }

    internal void Begin()
    {
        lock (_gate)
        {
            try
            {
                Directory.CreateDirectory(directory);
                var stamp = DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
                var path = Path.Combine(directory, $"take-{stamp}-{Guid.NewGuid():N}.jsonl");
                using (File.Open(path, FileMode.CreateNew, FileAccess.Write, FileShare.Read))
                {
                    // Reserve a unique log for this take.
                }

                _path = path;
                _issue = null;
            }
            catch (IOException)
            {
                _issue = "Could not create a session log.";
                throw;
            }
            catch (UnauthorizedAccessException)
            {
                _issue = "Could not create a session log.";
                throw;
            }
        }
    }

    internal void Append(HoneypotEvent entry)
    {
        var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(entry, JsonOptions) + "\n");
        lock (_gate)
        {
            try
            {
                using var output = File.Open(_path!, FileMode.Append, FileAccess.Write, FileShare.Read);
                if (output.Length + bytes.Length > MaxBytes)
                {
                    _issue = "The take's 8 MiB log limit was reached. Export it and start a new take.";
                    throw new IOException(_issue);
                }

                output.Write(bytes);
                output.Flush(flushToDisk: true);
            }
            catch (IOException)
            {
                _issue ??= "Could not write the session log.";
                throw;
            }
            catch (UnauthorizedAccessException)
            {
                _issue = "Could not write the session log.";
                throw;
            }
        }
    }

    internal string? Export(string format)
    {
        lock (_gate)
        {
            if (_path is null)
            {
                return null;
            }

            var entries = File.ReadLines(_path)
                .Select(line => JsonSerializer.Deserialize<HoneypotEvent>(line, JsonOptions) ??
                    throw new JsonException("Invalid session log entry."))
                .ToArray();
            if (format == "json")
            {
                return JsonSerializer.Serialize(entries, JsonOptions);
            }

            var csv = new StringBuilder("schemaVersion,timestampUtc,service,kind,peerAddress,interaction\r\n");
            foreach (var entry in entries)
            {
                // Only fixed labels and parsed loopback endpoints enter the log.
                csv.Append(CultureInfo.InvariantCulture,
                    $"{entry.SchemaVersion},{entry.TimestampUtc:O},{entry.Service},{entry.Kind},{entry.PeerAddress},{entry.Interaction}\r\n");
            }

            return csv.ToString();
        }
    }
}
