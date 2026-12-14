using BrowserGuard.Core.Models;

namespace BrowserGuard.Core.Diagnostics;

public static class DiagnosticReportBuilder
{
    /// <summary>
    /// Normalises a partial run: every expected check is present, missing ones are
    /// <see cref="CheckState.NotRun"/>. A skipped check therefore cannot look like success.
    /// </summary>
    public static DiagnosticReport Build(
        IEnumerable<DiagnosticCheck> checks,
        IEnumerable<(string Key, string Title)> expected,
        DateTimeOffset completedAt)
    {
        ArgumentNullException.ThrowIfNull(checks);
        ArgumentNullException.ThrowIfNull(expected);

        var byKey = checks
            .GroupBy(c => c.Key, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.Last(), StringComparer.Ordinal);

        var ordered = new List<DiagnosticCheck>();
        foreach (var (key, title) in expected)
        {
            ordered.Add(byKey.TryGetValue(key, out var existing)
                ? existing
                : new DiagnosticCheck { Key = key, Title = title, State = CheckState.NotRun });
        }

        return new DiagnosticReport { Checks = ordered, CompletedAt = completedAt };
    }

    public static DiagnosticCheck Success(string key, string title, string? details, TimeSpan duration) => new()
    {
        Key = key,
        Title = title,
        State = CheckState.Success,
        Details = details,
        Duration = duration,
    };

    public static DiagnosticCheck Failure(string key, string title, string details, TimeSpan? duration = null) => new()
    {
        Key = key,
        Title = title,
        State = CheckState.Failure,
        Details = details,
        Duration = duration,
    };

    public static DiagnosticCheck NotRun(string key, string title) => new()
    {
        Key = key,
        Title = title,
        State = CheckState.NotRun,
    };
}
