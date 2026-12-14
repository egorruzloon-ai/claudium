using BrowserGuard.Core.Chromium;
using BrowserGuard.Core.Models;

namespace BrowserGuard.Core.Abstractions;

/// <summary>
/// Starts and stops the browser process. <see cref="GetLiveness"/> answers "is the managed
/// workspace still running?" and must not rely on a single <see cref="System.Diagnostics.Process"/>
/// handle: Chromium hands a second launch over to the running instance and the started process
/// exits while the browser keeps running.
/// </summary>
public interface IBrowserLauncher
{
    Task<LaunchResult> LaunchAsync(ChromiumLaunchPlan plan, CancellationToken cancellationToken = default);

    /// <summary>Identity of the last launch; null before the first launch in this session.</summary>
    ManagedBrowserIdentity? Identity { get; }

    /// <summary>
    /// Declares the workspace identity to use when this process did not launch a browser
    /// itself — for example after a crash, where only a firewall journal is left behind.
    /// Ignored once a launch happened in this session.
    /// </summary>
    void AdoptIdentity(ManagedBrowserIdentity identity);

    /// <summary>
    /// Liveness of the managed workspace. <see cref="BrowserLiveness.Unknown"/> means "not
    /// provable" and must be handled exactly like "still running".
    /// </summary>
    BrowserLivenessReport GetLiveness();

    /// <summary>
    /// Called when rules from a previous run are still applied. If no identity is known at that
    /// point, the browser cannot be proven closed and liveness must report
    /// <see cref="BrowserLiveness.Unknown"/> instead of "exited".
    /// </summary>
    void RequireIdentityForLiveness(bool required);

    /// <summary>
    /// Liveness for stale rules left behind by a previous run (reboot or crash). Only an
    /// answer of <see cref="BrowserLiveness.Exited"/> permits recovery; the executable recorded
    /// in the firewall journal may substitute for a missing profile, never for a live process.
    /// </summary>
    BrowserLivenessReport GetRecoveryLiveness(string? journalExecutablePath);

    /// <summary>Convenience projection of <see cref="GetLiveness"/> for the window state.</summary>
    ProcessState GetState();

    Task WaitForWorkspaceExitAsync(CancellationToken cancellationToken);

    Task StopAsync(CancellationToken cancellationToken = default);
}
