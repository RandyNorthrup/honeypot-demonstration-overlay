using System.Globalization;

namespace Honeypot.Core;

/// <summary>Shared elapsed-time formatting so every view agrees digit for digit.</summary>
public static class TimeFormat
{
    /// <summary>Formats elapsed time as total hours, minutes, seconds (for example 02:05:09).</summary>
    public static string FormatElapsed(TimeSpan elapsed)
    {
        if (elapsed < TimeSpan.Zero)
        {
            elapsed = TimeSpan.Zero;
        }

        var totalHours = (long)elapsed.TotalHours;
        return string.Create(
            CultureInfo.InvariantCulture,
            $"{totalHours:D2}:{elapsed.Minutes:D2}:{elapsed.Seconds:D2}");
    }
}
