namespace BrowserGuard.Core.Models;

/// <summary>
/// Persisted diagnostic baseline. Contains no secrets: only the last observed public
/// address and the time of the observation.
/// </summary>
public sealed record DiagnosticState
{
    public static DiagnosticState Empty { get; } = new();

    public string? LastExternalIpv4 { get; init; }

    public DateTimeOffset? LastCheckedAt { get; init; }
}
