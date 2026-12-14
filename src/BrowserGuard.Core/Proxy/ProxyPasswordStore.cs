using System.Security.Cryptography;
using System.Text.Json;
using BrowserGuard.Core.Abstractions;
using BrowserGuard.Core.Models;

namespace BrowserGuard.Core.Proxy;

/// <summary>Reads credentials only for the endpoint and login they were entered for.</summary>
public sealed class ProxyPasswordStore(ISecretStore secrets)
{
    public Task<string?> GetAsync(ProxySettings proxy, CancellationToken cancellationToken = default) =>
        proxy.HasCredentials ? secrets.GetAsync(KeyFor(proxy), cancellationToken) : Task.FromResult<string?>(null);

    public Task<string?> ResolveEditAsync(ProxySettings current, ProxySettings proposed, string? enteredPassword)
    {
        if (!proposed.HasCredentials)
        {
            return Task.FromResult<string?>(null);
        }

        if (!string.IsNullOrEmpty(enteredPassword))
        {
            return Task.FromResult<string?>(enteredPassword);
        }

        return Identify(current) == Identify(proposed) ? GetAsync(proposed) : Task.FromResult<string?>(null);
    }

    public Task SetAsync(ProxySettings proxy, string password)
    {
        ArgumentException.ThrowIfNullOrEmpty(password);
        if (!proxy.HasCredentials)
        {
            throw new ArgumentException("Укажите логин прокси.", nameof(proxy));
        }

        return secrets.SetAsync(KeyFor(proxy), password);
    }

    private static string KeyFor(ProxySettings proxy)
    {
        var identity = JsonSerializer.SerializeToUtf8Bytes(Identify(proxy));
        return "proxy.credentials.v2." + Convert.ToHexString(SHA256.HashData(identity));
    }

    private static ProxyIdentity Identify(ProxySettings proxy)
    {
        var host = proxy.Host.Trim();
        return new ProxyIdentity(
            (proxy with { Host = host }).TryGetIpAddress(out var address) ? address.ToString() : host.ToLowerInvariant(),
            proxy.Port,
            proxy.Protocol,
            proxy.Username);
    }

    private sealed record ProxyIdentity(string Host, int Port, ProxyProtocol Protocol, string? Username);
}
