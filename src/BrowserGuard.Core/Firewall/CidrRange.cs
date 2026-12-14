using System.Net;
using System.Net.Sockets;

namespace BrowserGuard.Core.Firewall;

/// <summary>A minimal IPv4 CIDR block, used to build "everything except the proxy IP" rules.</summary>
public readonly record struct CidrRange(uint Network, int PrefixLength)
{
    public uint Mask => PrefixLength == 0 ? 0u : uint.MaxValue << (32 - PrefixLength);

    public uint First => Network & Mask;

    public uint Last => First | ~Mask;

    public string ToCidr()
    {
        Span<byte> bytes = stackalloc byte[4];
        bytes[0] = (byte)(Network >> 24);
        bytes[1] = (byte)(Network >> 16);
        bytes[2] = (byte)(Network >> 8);
        bytes[3] = (byte)Network;
        return $"{new IPAddress(bytes)}/{PrefixLength}";
    }

    public bool Contains(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        var value = ToUInt32(address);
        return (value & Mask) == First;
    }

    public static uint ToUInt32(IPAddress address)
    {
        Span<byte> bytes = stackalloc byte[4];
        if (!address.TryWriteBytes(bytes, out _))
        {
            throw new ArgumentException("Ожидался IPv4-адрес.", nameof(address));
        }

        return ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
    }

    /// <summary>
    /// All IPv4 space except <paramref name="address"/>, as 32 disjoint CIDR blocks.
    /// This is how Mode B expresses "allow only the proxy IP" with Windows Firewall,
    /// where block rules take precedence over allow rules.
    /// </summary>
    public static IReadOnlyList<CidrRange> ComplementOf(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork)
        {
            throw new ArgumentException("Дополнение строится только для IPv4.", nameof(address));
        }

        var value = ToUInt32(address);
        var result = new List<CidrRange>(32);

        for (var i = 0; i < 32; i++)
        {
            var prefixMask = i == 0 ? 0u : uint.MaxValue << (32 - i);
            var baseNetwork = value & prefixMask;
            var shift = 31 - i;
            var originalBit = (value >> shift) & 1u;
            var flippedBit = originalBit ^ 1u;
            var network = baseNetwork | (flippedBit << shift);
            result.Add(new CidrRange(network, i + 1));
        }

        return result;
    }
}
