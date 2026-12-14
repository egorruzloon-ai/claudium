namespace BrowserGuard.Core.Diagnostics;

public enum IpChange
{
    /// <summary>Nothing to compare: no baseline or no current address.</summary>
    Unknown = 0,

    Unchanged = 1,

    Changed = 2,
}

/// <summary>
/// Compares the public address seen through the proxy with the previous observation.
/// A provider that silently rotates the address breaks allow-list firewall rules,
/// so the change must be surfaced explicitly.
/// </summary>
public static class IpChangeDetector
{
    public static IpChange Compare(string? previous, string? current)
    {
        if (!IsIpv4(previous) || !IsIpv4(current))
        {
            return IpChange.Unknown;
        }

        return string.Equals(previous!.Trim(), current!.Trim(), StringComparison.Ordinal)
            ? IpChange.Unchanged
            : IpChange.Changed;
    }

    private static bool IsIpv4(string? value) =>
        !string.IsNullOrWhiteSpace(value) &&
        System.Net.IPAddress.TryParse(value.Trim(), out var address) &&
        address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork;
}
