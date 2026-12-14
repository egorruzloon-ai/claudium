using System.Net;

namespace BrowserGuard.Core.Models;

/// <summary>
/// Proxy endpoint configuration. The password is never part of this type:
/// it lives in <see cref="Abstractions.ISecretStore"/> only.
/// </summary>
public sealed record ProxySettings
{
    public string Host { get; init; } = string.Empty;

    public int Port { get; init; } = 1080;

    public ProxyProtocol Protocol { get; init; } = ProxyProtocol.Socks5;

    /// <summary>Optional login for the upstream proxy. Never the password.</summary>
    public string? Username { get; init; }

    public bool HasCredentials => !string.IsNullOrWhiteSpace(Username);

    public string ToEndpointString()
    {
        var scheme = Protocol switch
        {
            ProxyProtocol.Socks5 => "socks5",
            ProxyProtocol.Https => "https",
            _ => "http",
        };
        var host = Host.Contains(':') && !Host.StartsWith("[", StringComparison.Ordinal)
            ? $"[{Host}]"
            : Host;
        return $"{scheme}://{host}:{Port}";
    }

    public bool TryGetIpAddress(out IPAddress address) =>
        IPAddress.TryParse(Host.Trim('[', ']'), out address!);

    /// <summary>Redacted representation safe for logs and UI diagnostics.</summary>
    public override string ToString() => ToEndpointString();
}
