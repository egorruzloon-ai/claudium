using BrowserGuard.Core.Models;

namespace BrowserGuard.Core.Abstractions;

public interface ISettingsRepository
{
    Task<AppSettings> LoadAsync(CancellationToken cancellationToken = default);

    Task SaveAsync(AppSettings settings, CancellationToken cancellationToken = default);
}

/// <summary>
/// Secret storage boundary. Implementations must never write plaintext secrets to disk,
/// logs or audit output. Windows implementation uses DPAPI.
/// </summary>
public interface ISecretStore
{
    Task<string?> GetAsync(string key, CancellationToken cancellationToken = default);

    Task SetAsync(string key, string secret, CancellationToken cancellationToken = default);

    Task DeleteAsync(string key, CancellationToken cancellationToken = default);
}

public interface IProxyProbe
{
    Task<ProxyProbeResult> ProbeAsync(
        ProxySettings settings,
        string? password,
        CancellationToken cancellationToken = default);
}

/// <summary>Loopback SOCKS5 relay that adds upstream authentication.</summary>
public interface IProxyRelay : IAsyncDisposable
{
    bool IsRunning { get; }

    RelayEndpoint? Endpoint { get; }

    Task<RelayEndpoint> StartAsync(
        ProxySettings upstream,
        string? password,
        CancellationToken cancellationToken = default);

    Task StopAsync(CancellationToken cancellationToken = default);
}

/// <summary>Starts Chromium in the current relay's job and verifies ownership.</summary>
public interface IRelayBrowserLauncher
{
    Task<System.Diagnostics.Process> StartRelayedBrowserAsync(
        System.Diagnostics.ProcessStartInfo start, Func<int, CancellationToken, Task> confirmIsolation,
        CancellationToken cancellationToken = default);

    bool OwnsBrowserProcess(int processId);

    bool? HasActiveBrowserProcesses();

    Task WaitForBrowserJobExitAsync(CancellationToken cancellationToken);

    Task TerminateBrowserJobAsync(CancellationToken cancellationToken);

    bool OwnsBrowserConnection(System.Net.IPEndPoint server, System.Net.IPEndPoint peer);
}

public interface IFirewallController
{
    /// <summary>
    /// False while the isolation feature is not implemented for this build.
    /// The UI must not offer a switch that cannot work.
    /// </summary>
    bool IsSupported { get; }

    Task<IsolationState> GetStateAsync(CancellationToken cancellationToken = default);

    Task<IsolationState> ApplyAsync(string browserExecutablePath, CancellationToken cancellationToken = default);

    Task ConfirmLaunchAsync(string executable, int processId, CancellationToken cancellationToken = default);

    Task RestoreAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Executable recorded in the firewall journal of the previous run, or null when no journal
    /// exists. Used only to prove that a stale ruleset can no longer have a live browser.
    /// </summary>
    string? GetJournalExecutablePath();
}

public interface IExternalIpProvider
{
    Task<string?> GetExternalIpv4Async(
        ProxySettings settings,
        string? password,
        CancellationToken cancellationToken = default);
}

/// <summary>External IPv6 address as seen through the proxy; null when the proxy exit could not be verified.</summary>
public interface IExternalIpv6Provider
{
    Task<string?> GetExternalIpv6Async(
        ProxySettings settings,
        string? password,
        CancellationToken cancellationToken = default);
}

/// <summary>Resolver that the proxy exit node uses, as observed by a public service.</summary>
public interface IDnsProbe
{
    Task<DnsProbeResult?> ResolveAsync(
        ProxySettings settings,
        string? password,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Runs a hidden Chromium instance with the same WebRTC policy used for the real profile
/// and reports the gathered ICE candidates.
/// </summary>
public interface IWebRtcProbe
{
    Task<WebRtcProbeResult> ProbeAsync(
        ProxySettings settings,
        string? password,
        string chromiumPath,
        string? proxyExitIpv4,
        CancellationToken cancellationToken = default);
}

/// <summary>Stores the public-address baseline used for change detection.</summary>
public interface IDiagnosticStateStore
{
    Task<DiagnosticState> LoadAsync(CancellationToken cancellationToken = default);

    Task SaveAsync(DiagnosticState state, CancellationToken cancellationToken = default);
}

/// <summary>End-to-end diagnostics. The only API the UI needs for a check run.</summary>
public interface IConnectivityDiagnostics
{
    Task<DiagnosticReport> RunAsync(
        DiagnosticsRequest request,
        CancellationToken cancellationToken = default,
        IProgress<DiagnosticCheck>? progress = null);
}
