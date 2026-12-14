using System.Net;

namespace BrowserGuard.Core.Firewall;

internal static class FirewallAddressSet
{
    private static bool IsAny(string? value) => string.IsNullOrEmpty(value) || value == "*";

    internal static bool Matches(string? actual, string? expected)
    {
        if (IsAny(expected))
        {
            return IsAny(actual);
        }

        if (IsAny(actual))
        {
            return false;
        }

        var actualRanges = actual!.Split(',').Select(ParseRange).ToArray();
        var expectedRanges = expected!.Split(',').Select(ParseRange).ToArray();
        return actualRanges.All(range => range is not null) &&
            expectedRanges.All(range => range is not null) &&
            actualRanges.ToHashSet().SetEquals(expectedRanges);
    }

    private static (IPAddress First, IPAddress Last)? ParseRange(string text)
    {
        var parts = text.Trim().Split(['/', '-'], 2);
        if (!IPAddress.TryParse(parts[0], out var first))
        {
            return null;
        }

        if (parts.Length == 1)
        {
            return (first, first);
        }

        if (text.Contains('-'))
        {
            return IPAddress.TryParse(parts[1], out var last) ? (first, last) : null;
        }

        var low = first.GetAddressBytes();
        var high = first.GetAddressBytes();
        if (!int.TryParse(parts[1], out var prefix))
        {
            if (low.Length != 4 || !IPAddress.TryParse(parts[1], out var mask) ||
                mask.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
            {
                return null;
            }

            var bits = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(mask.GetAddressBytes());
            prefix = System.Numerics.BitOperations.LeadingZeroCount(~bits);
            if (bits != (prefix == 0 ? 0u : uint.MaxValue << (32 - prefix)))
            {
                return null;
            }
        }

        if (prefix < 0 || prefix > low.Length * 8)
        {
            return null;
        }

        for (var index = 0; index < low.Length; index++)
        {
            var mask = (byte)(255 << (8 - Math.Clamp(prefix - index * 8, 0, 8)));
            low[index] &= mask;
            high[index] |= (byte)~mask;
        }

        return (new IPAddress(low), new IPAddress(high));
    }

}
