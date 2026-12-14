using BrowserGuard.Core.Abstractions;
using BrowserGuard.Network.Navigation;
using Microsoft.Extensions.Logging;

namespace BrowserGuard.App.Services;

public sealed class NavigationCoordinator(ILogger<NavigationGuard> logger, IRelayBrowserLauncher browser) : IAsyncDisposable
{
    private NavigationGuard? _guard;

    public async Task<string> StartAsync(int relayPort, CancellationToken cancellationToken = default)
    {
        await StopAsync().ConfigureAwait(false);
        var guard = new NavigationGuard(logger, browser.OwnsBrowserConnection);
        await guard.StartAsync(relayPort, cancellationToken).ConfigureAwait(false);
        _guard = guard;
        return guard.PacUrl ?? throw new InvalidOperationException("Не удалось запустить локальный PAC.");
    }

    public async Task StopAsync()
    {
        var guard = _guard;
        _guard = null;
        if (guard is not null)
        {
            await guard.DisposeAsync().ConfigureAwait(false);
        }
    }

    public async ValueTask DisposeAsync() => await StopAsync().ConfigureAwait(false);
}
