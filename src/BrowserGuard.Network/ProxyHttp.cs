using System.Net;
using System.Net.Http;
using BrowserGuard.Core.Models;

namespace BrowserGuard.Network;

/// <summary>
/// Creates HTTP handlers that go through the configured proxy. SOCKS5 credentials are
/// supported here (unlike Chromium), so diagnostics do not need the relay.
/// </summary>
internal static class ProxyHttp
{
    public static TimeSpan RequestTimeout { get; } = TimeSpan.FromSeconds(12);

    public static SocketsHttpHandler CreateHandler(ProxySettings settings, string? password)
    {
        ArgumentNullException.ThrowIfNull(settings);

        var scheme = settings.Protocol switch
        {
            ProxyProtocol.Socks5 => "socks5",
            ProxyProtocol.Https => "https",
            _ => "http",
        };
        var proxy = new WebProxy($"{scheme}://{settings.Host}:{settings.Port}");

        if (!string.IsNullOrEmpty(settings.Username))
        {
            proxy.Credentials = new NetworkCredential(settings.Username, password);
        }

        return new SocketsHttpHandler
        {
            Proxy = proxy,
            UseProxy = true,
            ConnectTimeout = TimeSpan.FromSeconds(10),
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            AutomaticDecompression = DecompressionMethods.All,
        };
    }

    public static HttpClient CreateClient(ProxySettings settings, string? password)
    {
        var handler = CreateHandler(settings, password);
        return new HttpClient(handler, disposeHandler: true) { Timeout = RequestTimeout };
    }
}
