namespace BrowserGuard.Core.Models;

/// <summary>Supported proxy protocols. Chromium itself supports SOCKS5 and HTTP(S).</summary>
public enum ProxyProtocol
{
    /// <summary>SOCKS5 (RFC 1928). Chromium cannot authenticate to it — a local relay is required.</summary>
    Socks5 = 0,

    /// <summary>HTTP proxy: plain HTTP CONNECT (Basic auth). Most providers offer this.</summary>
    Http = 1,

    /// <summary>HTTPS proxy: CONNECT over TLS (TLS to the proxy itself).</summary>
    Https = 2,
}
