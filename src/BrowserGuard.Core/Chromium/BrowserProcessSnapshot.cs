namespace BrowserGuard.Core.Chromium;

/// <summary>
/// One row of the OS process table, limited to browser candidates. <see cref="CommandLine"/>
/// is null when the OS refused to disclose it; that is not the same as "no switches".
/// </summary>
public sealed record BrowserProcessInfo
{
    public required int ProcessId { get; init; }

    public int ParentProcessId { get; init; }

    public string? Name { get; init; }

    public string? ExecutablePath { get; init; }

    /// <summary>Full command line, or null when it could not be read.</summary>
    public string? CommandLine { get; init; }
}

/// <summary>
/// Process table sample used to answer "is the managed browser still alive?".
/// An incomplete sample can never prove that the browser exited.
/// </summary>
public sealed record BrowserProcessSnapshot
{
    public IReadOnlyList<BrowserProcessInfo> Processes { get; init; } = [];

    /// <summary>Non-null when the operating system could not be queried.</summary>
    public string? Error { get; init; }

    public bool IsComplete => Error is null;

    public static BrowserProcessSnapshot Complete(IReadOnlyList<BrowserProcessInfo> processes) =>
        new() { Processes = processes };

    public static BrowserProcessSnapshot Failed(string error) => new() { Error = error };
}

public enum BrowserLiveness
{
    /// <summary>Proven: no process of the managed workspace is alive.</summary>
    Exited = 0,

    /// <summary>Proven: at least one process belongs to the managed workspace.</summary>
    Alive = 1,

    /// <summary>Not provable. Must be treated as "possibly alive" (fail closed).</summary>
    Unknown = 2,
}

/// <summary>
/// The answer to the liveness question. Only <see cref="BrowserLiveness.Exited"/> permits
/// restoring network access; <see cref="BrowserLiveness.Unknown"/> never does.
/// </summary>
public sealed record BrowserLivenessReport
{
    public BrowserLiveness Liveness { get; init; } = BrowserLiveness.Unknown;

    /// <summary>Processes that belong to the managed workspace (alive or unverifiable).</summary>
    public IReadOnlyList<int> ProcessIds { get; init; } = [];

    public string? Reason { get; init; }

    public bool ProvesExited => Liveness == BrowserLiveness.Exited;

    public bool ProvesAlive => Liveness == BrowserLiveness.Alive;

    public static BrowserLivenessReport Alive(IReadOnlyList<int> processIds, string? reason = null) =>
        new() { Liveness = BrowserLiveness.Alive, ProcessIds = processIds, Reason = reason };

    public static BrowserLivenessReport Exited(string? reason = null) =>
        new() { Liveness = BrowserLiveness.Exited, Reason = reason };

    public static BrowserLivenessReport Unknown(string? reason = null) =>
        new() { Liveness = BrowserLiveness.Unknown, Reason = reason };
}
