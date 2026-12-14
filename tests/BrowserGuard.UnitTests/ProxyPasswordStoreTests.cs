using BrowserGuard.Core.Abstractions;
using BrowserGuard.Core.Models;
using BrowserGuard.Core.Proxy;

namespace BrowserGuard.UnitTests;

public sealed class ProxyPasswordStoreTests
{
    private static readonly ProxySettings Original = new()
    {
        Host = "proxy.example.test",
        Port = 443,
        Protocol = ProxyProtocol.Https,
        Username = "user",
    };

    [Theory]
    [InlineData("other.example.test", 443, ProxyProtocol.Https, "user")]
    [InlineData("proxy.example.test", 444, ProxyProtocol.Https, "user")]
    [InlineData("proxy.example.test", 443, ProxyProtocol.Http, "user")]
    [InlineData("proxy.example.test", 443, ProxyProtocol.Https, "User")]
    [InlineData("proxy.example.test", 443, ProxyProtocol.Https, null)]
    public async Task ChangedIdentityCannotReusePassword(string host, int port, ProxyProtocol protocol, string? login)
    {
        var storage = new ProxyPasswordStore(new MemorySecrets());
        await storage.SetAsync(Original, "old-test-value");
        var proposed = new ProxySettings { Host = host, Port = port, Protocol = protocol, Username = login };

        Assert.Null(await storage.GetAsync(proposed));
        Assert.Null(await storage.ResolveEditAsync(Original, proposed, ""));
        Assert.Equal("old-test-value", await storage.GetAsync(Original));
    }

    [Fact]
    public async Task ExplicitEntryAndMatchingSavedIdentityAreSupported()
    {
        var storage = new ProxyPasswordStore(new MemorySecrets());
        var proposed = Original with { Host = "new.example.test" };
        await storage.SetAsync(Original, "old-test-value");

        Assert.Equal("old-test-value", await storage.ResolveEditAsync(
            Original, Original with { Host = "PROXY.EXAMPLE.TEST" }, ""));
        Assert.Equal("new-test-value", await storage.ResolveEditAsync(Original, proposed, "new-test-value"));

        await storage.SetAsync(proposed, "new-test-value");
        // Writing the proposed secret before saving settings leaves the previous configuration usable.
        Assert.Equal("old-test-value", await storage.GetAsync(Original));
        Assert.Null(await storage.ResolveEditAsync(Original, proposed, ""));
        Assert.Equal("new-test-value", await storage.ResolveEditAsync(proposed, proposed, ""));
    }

    [Fact]
    public async Task UnboundLegacyPasswordRequiresExplicitEntry()
    {
        var secrets = new MemorySecrets();
        await secrets.SetAsync("proxy.password", "legacy-test-value");
        var storage = new ProxyPasswordStore(secrets);

        Assert.Null(await storage.GetAsync(Original));
        Assert.Null(await storage.ResolveEditAsync(Original, Original, ""));
    }

    private sealed class MemorySecrets : ISecretStore
    {
        private readonly Dictionary<string, string> _values = new();

        public Task<string?> GetAsync(string key, CancellationToken cancellationToken = default) =>
            Task.FromResult(_values.GetValueOrDefault(key));

        public Task SetAsync(string key, string secret, CancellationToken cancellationToken = default)
        {
            _values[key] = secret;
            return Task.CompletedTask;
        }

        public Task DeleteAsync(string key, CancellationToken cancellationToken = default)
        {
            _values.Remove(key);
            return Task.CompletedTask;
        }
    }
}
