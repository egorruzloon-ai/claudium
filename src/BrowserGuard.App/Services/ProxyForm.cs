using BrowserGuard.App.Localization;
using BrowserGuard.Core.Models;
using BrowserGuard.Core.Proxy;
using BrowserGuard.Network;

namespace BrowserGuard.App.Services;

public sealed record ProtocolOption(string Name, ProxyProtocol? Value);

internal static class ProxyForm
{
    public static IReadOnlyList<ProtocolOption> Options() =>
    [
        new(UiText.Key("Proxy.Automatic"), null),
        new("SOCKS5", ProxyProtocol.Socks5),
        new("HTTP", ProxyProtocol.Http),
        new("HTTPS (TLS)", ProxyProtocol.Https),
    ];

    public static ProxyProtocol? SavedProtocol(ProxySettings proxy) =>
        string.IsNullOrWhiteSpace(proxy.Host) ? null : proxy.Protocol;

    public static async Task<(ProxySettings? Proxy, string? Error)> ResolveAsync(
        string host, string portText, string username, ProxyProtocol? protocol,
        CancellationToken cancellationToken = default)
    {
        if (!int.TryParse(portText.Trim(), out var port))
        {
            return (null, UiText.Key("Settings.InvalidPort"));
        }

        var proxy = new ProxySettings
        {
            Host = host.Trim(),
            Port = port,
            Protocol = protocol ?? ProxyProtocol.Https,
            Username = string.IsNullOrWhiteSpace(username) ? null : username.Trim(),
        };
        var validation = ProxySettingsValidator.Validate(proxy);
        if (!validation.IsValid)
        {
            return (null, string.Join(Environment.NewLine, validation.Errors));
        }

        if (protocol.HasValue)
        {
            return (proxy, null);
        }

        var detected = await ProxyProtocolDetector.DetectAsync(proxy.Host, proxy.Port, cancellationToken)
            .ConfigureAwait(true);
        return detected.HasValue
            ? (proxy with { Protocol = detected.Value }, null)
            : (null, UiText.Key("Proxy.ProtocolNotDetected"));
    }
}
