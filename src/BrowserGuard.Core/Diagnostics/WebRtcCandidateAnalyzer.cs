using System.Net;
using System.Net.Sockets;

namespace BrowserGuard.Core.Diagnostics;

/// <summary>
/// Interprets ICE candidates gathered by a browser.
/// A public address in a server-reflexive/relay candidate that differs from the proxy
/// exit address means the browser reached the network directly — a WebRTC leak.
/// Private and mDNS host candidates are expected and are not leaks.
/// </summary>
public static class WebRtcCandidateAnalyzer
{
    public sealed record Result
    {
        public int CandidateCount { get; init; }

        public IReadOnlyList<string> PublicAddresses { get; init; } = [];

        /// <summary>Public addresses that did not match the proxy exit address.</summary>
        public IReadOnlyList<string> LeakedAddresses { get; init; } = [];
    }

    public static Result Analyze(IEnumerable<string> candidates, string? proxyExitIpv4)
    {
        ArgumentNullException.ThrowIfNull(candidates);

        var count = 0;
        var publicAddresses = new List<string>();
        var leaked = new List<string>();
        var exit = proxyExitIpv4?.Trim();

        foreach (var raw in candidates)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            var line = raw.Trim();
            if (line.StartsWith("a=candidate:", StringComparison.OrdinalIgnoreCase))
            {
                line = line[2..];
            }

            if (line.StartsWith("candidate:", StringComparison.OrdinalIgnoreCase))
            {
                line = line["candidate:".Length..];
            }

            var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 8)
            {
                continue;
            }

            var address = parts[4];
            var type = parts[7];

            if (address.EndsWith(".local", StringComparison.OrdinalIgnoreCase))
            {
                count++;
                continue;
            }

            if (!IPAddress.TryParse(address.Trim('[', ']'), out var ip))
            {
                continue;
            }

            count++;

            if (IsPrivate(ip))
            {
                continue;
            }

            var text = ip.ToString();
            if (!publicAddresses.Contains(text, StringComparer.OrdinalIgnoreCase))
            {
                publicAddresses.Add(text);
            }

            var proxied = string.Equals(text, exit, StringComparison.OrdinalIgnoreCase);

            // A host candidate with a public address is a direct interface, never the proxy.
            var direct = type.Equals("host", StringComparison.OrdinalIgnoreCase) || !proxied;

            if (direct && !leaked.Contains(text, StringComparer.OrdinalIgnoreCase))
            {
                leaked.Add(text);
            }
        }

        return new Result
        {
            CandidateCount = count,
            PublicAddresses = publicAddresses,
            LeakedAddresses = leaked,
        };
    }

    public static bool IsPrivate(IPAddress address)
    {
        if (IPAddress.IsLoopback(address))
        {
            return true;
        }

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = address.GetAddressBytes();
            return b[0] == 10
                || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
                || (b[0] == 192 && b[1] == 168)
                || (b[0] == 169 && b[1] == 254)
                || (b[0] == 100 && b[1] >= 64 && b[1] <= 127)
                || b[0] == 0;
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (address.IsIPv6LinkLocal || address.IsIPv6SiteLocal || address.IsIPv6UniqueLocal)
            {
                return true;
            }

            // IPv4-mapped addresses: classify by the embedded IPv4 value.
            if (address.IsIPv4MappedToIPv6)
            {
                return IsPrivate(address.MapToIPv4());
            }
        }

        return false;
    }
}
