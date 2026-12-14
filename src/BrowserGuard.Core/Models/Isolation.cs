namespace BrowserGuard.Core.Models;

/// <summary>Isolation strategies documented in docs/KILL-SWITCH.md.</summary>
public enum IsolationMode
{
    /// <summary>No firewall rules are managed by Browser Guard.</summary>
    Disabled = 0,

    /// <summary>Mode A: all outbound traffic of the browser is blocked; only loopback works.</summary>
    LoopbackOnly = 1,

    /// <summary>Mode B: outbound is limited to the proxy IPv4 address via CIDR complement rules.</summary>
    // Older persistent journals use this value for verified recovery.
    AllowOnlyProxy = 2,
}

public sealed record IsolationState
{
    public static IsolationState Unknown { get; } = new();

    public bool Applied { get; init; }

    public IsolationMode Mode { get; init; } = IsolationMode.Disabled;

    public int RuleCount { get; init; }

    public string? Details { get; init; }

    public DateTimeOffset? AppliedAt { get; init; }

    /// <summary>True when rules were left behind by a previous crashed session.</summary>
    public bool RestorePending { get; init; }
}
