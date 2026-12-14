using System.Net;
using BrowserGuard.Core.Models;

namespace BrowserGuard.Core.Firewall;

/// <summary>Protocol numbers used by Windows Firewall rules.</summary>
public enum FirewallProtocol
{
    Any = 256,
    Tcp = 6,
    Udp = 17,
}

/// <summary>
/// A single outbound block rule. The plan is built in Core so the exact rule set can be
/// unit-tested on Linux; applying it needs Windows and administrator rights.
/// </summary>
public sealed record FirewallRuleSpec
{
    public required string Name { get; init; }

    public required FirewallProtocol Protocol { get; init; }

    /// <summary>Full path of the executable; null is not allowed for Browser Guard rules.</summary>
    public required string ApplicationPath { get; init; }

    /// <summary>Comma-separated CIDR list; null means any remote address.</summary>
    public string? RemoteAddresses { get; init; }

    public string Description { get; init; } = string.Empty;
}

/// <summary>Immutable description of the firewall state for one isolation run.</summary>
public sealed record FirewallPlan
{
    public required IsolationMode Mode { get; init; }

    public required IReadOnlyList<FirewallRuleSpec> Rules { get; init; }

    public string? ChromePath { get; init; }

    public string? ProxyIp { get; init; }

    public IReadOnlyList<string> RuleNames => Rules.Select(r => r.Name).ToArray();
}
