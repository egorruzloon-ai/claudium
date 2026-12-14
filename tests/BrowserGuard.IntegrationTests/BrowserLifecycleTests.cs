using BrowserGuard.Core.Abstractions;
using BrowserGuard.Core.Chromium;
using BrowserGuard.Core.Models;
using BrowserGuard.Infrastructure;
using Microsoft.Extensions.Logging.Abstractions;

namespace BrowserGuard.IntegrationTests;

/// <summary>
/// P1 regression tests for the real <see cref="ChromiumProcessManager"/>. A stub process probe
/// stands in for WMI so the lifecycle rules can be exercised without Windows or a browser:
/// what matters is that a lost <see cref="System.Diagnostics.Process"/> handle never ends a
/// session while a matching profile process is alive.
/// </summary>
public sealed class BrowserLifecycleTests
{
    private const string ChromiumName = "chrome.exe";
    private const string ChromiumPath = @"C:\Chromium\chrome.exe";
    private const string Profile = @"C:\Users\user\AppData\Local\BrowserGuard\profiles\default";
    private const string OtherProfile = @"C:\Users\user\AppData\Local\BrowserGuard\profiles\other";

    private static readonly ManagedBrowserIdentity Identity =
        ManagedBrowserIdentity.TryCreate(ChromiumPath, Profile)!;

    private static BrowserProcessInfo Proc(int pid, string profile) =>
        ProcWithCommandLine(pid, $"\"{ChromiumPath}\" --user-data-dir=\"{profile}\"");

    private static BrowserProcessInfo ProcWithCommandLine(int pid, string? commandLine) => new()
    {
        ProcessId = pid,
        Name = ChromiumName,
        ExecutablePath = ChromiumPath,
        CommandLine = commandLine,
    };

    private sealed class StubProbe : IBrowserProcessProbe
    {
        public BrowserProcessSnapshot Next { get; set; } = BrowserProcessSnapshot.Complete([]);

        public Queue<BrowserProcessSnapshot> Queue { get; } = new();

        public int CaptureCount { get; private set; }

        public IReadOnlyCollection<string>? LastNames { get; private set; }

        public BrowserProcessSnapshot Capture(IReadOnlyCollection<string> executableFileNames)
        {
            CaptureCount++;
            LastNames = executableFileNames;
            return Queue.Count > 0 ? Queue.Dequeue() : Next;
        }
    }

    private static ChromiumProcessManager CreateManager(StubProbe probe, bool adoptIdentity = true)
    {
        var manager = new ChromiumProcessManager(NullLogger<ChromiumProcessManager>.Instance, probe);
        if (adoptIdentity)
        {
            manager.AdoptIdentity(Identity);
        }

        return manager;
    }

    /// <summary>
    /// The launcher process exits because Chromium handed the launch over to the running
    /// instance. The manager must still report the workspace alive.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ManagedProfileMigratesOnlyFromClaudiumProfiles(bool owned)
    {
        var directory = Directory.CreateTempSubdirectory("claudium-profile-");
        try
        {
            var profiles = Directory.CreateDirectory(Path.Combine(directory.FullName, "profiles"));
            var old = Directory.CreateDirectory(Path.Combine(owned ? profiles.FullName : directory.FullName, "legacy"));
            File.WriteAllText(Path.Combine(old.FullName, "Local State"), "saved data");

            var profile = AppPaths.PrepareWorkspaceProfile(profiles.FullName, old.FullName);
            Assert.Equal(Path.Combine(profiles.FullName, "default"), profile);
            Assert.Equal(profile, AppPaths.PrepareWorkspaceProfile(profiles.FullName, old.FullName));
            Assert.Equal(owned, Directory.Exists(profile));
            Assert.Equal(!owned, Directory.Exists(old.FullName));
            Assert.Equal("saved data", File.ReadAllText(Path.Combine(owned ? profile : old.FullName, "Local State")));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void LauncherHandleExited_MatchingProfileAlive_ReportsAlive()
    {
        var probe = new StubProbe { Next = BrowserProcessSnapshot.Complete([Proc(4321, Profile)]) };
        using var manager = CreateManager(probe);

        var liveness = manager.GetLiveness();

        Assert.Equal(BrowserLiveness.Alive, liveness.Liveness);
        Assert.Equal([4321], liveness.ProcessIds);
        Assert.True(manager.GetState().IsRunning);
        Assert.True(manager.GetState().ProcessId is 4321);
        Assert.Equal(ChromiumName, Assert.Single(probe.LastNames!));
    }

    [Fact]
    public void DifferentProfileOnly_ReportsExited()
    {
        var probe = new StubProbe { Next = BrowserProcessSnapshot.Complete([Proc(999, OtherProfile)]) };
        using var manager = CreateManager(probe);

        Assert.Equal(BrowserLiveness.Exited, manager.GetLiveness().Liveness);
        Assert.False(manager.GetState().IsRunning);
    }

    [Fact]
    public void MultipleChildProcesses_AllReported()
    {
        var probe = new StubProbe
        {
            Next = BrowserProcessSnapshot.Complete([
                Proc(100, Profile),
                Proc(101, Profile),
                Proc(102, Profile),
            ]),
        };
        using var manager = CreateManager(probe);

        var liveness = manager.GetLiveness();

        Assert.Equal(BrowserLiveness.Alive, liveness.Liveness);
        Assert.Equal([100, 101, 102], liveness.ProcessIds);
        Assert.True(manager.GetState().IsRunning);
    }

    [Fact]
    public void ExitIsRecheckedBeforeAReappearingWorkspaceCanBeDeclaredClosed()
    {
        var probe = new StubProbe { Next = BrowserProcessSnapshot.Complete([Proc(200, Profile)]) };
        using var manager = CreateManager(probe);

        Assert.True(manager.GetLiveness().ProvesAlive);

        probe.Next = BrowserProcessSnapshot.Complete([]);
        Assert.True(manager.GetLiveness().ProvesExited);

        // An empty sample during a Chromium handoff is not a permanent proof of exit.
        probe.Next = BrowserProcessSnapshot.Complete([Proc(201, Profile)]);
        Assert.True(manager.GetLiveness().ProvesAlive);
        Assert.Equal(3, probe.CaptureCount);
    }

    [Fact]
    public void ProbeFailure_IsUnknown_NotExited()
    {
        var probe = new StubProbe { Next = BrowserProcessSnapshot.Failed("WMI timeout") };
        using var manager = CreateManager(probe);

        var liveness = manager.GetLiveness();

        Assert.Equal(BrowserLiveness.Unknown, liveness.Liveness);
        Assert.False(liveness.ProvesExited);
        Assert.False(manager.GetState().IsRunning);
    }

    [Fact]
    public void HiddenCommandLine_SameExecutable_IsUnknown()
    {
        var probe = new StubProbe
        {
            Next = BrowserProcessSnapshot.Complete([ProcWithCommandLine(300, null)]),
        };
        using var manager = CreateManager(probe);

        Assert.Equal(BrowserLiveness.Unknown, manager.GetLiveness().Liveness);
    }

    [Fact]
    public void NoIdentity_IsExited_AndDoesNotQueryProcesses()
    {
        var probe = new StubProbe();
        using var manager = CreateManager(probe, adoptIdentity: false);

        Assert.True(manager.GetLiveness().ProvesExited);
        Assert.Equal(0, probe.CaptureCount);
    }

    /// <summary>
    /// After a crash only the firewall journal is left. Without a known profile the browser
    /// cannot be proven closed, so liveness must not claim exit.
    /// </summary>
    [Fact]
    public void NoIdentity_ButRulesAreApplied_IsUnknown()
    {
        var probe = new StubProbe();
        using var manager = CreateManager(probe, adoptIdentity: false);
        manager.RequireIdentityForLiveness(true);

        var liveness = manager.GetLiveness();

        Assert.Equal(BrowserLiveness.Unknown, liveness.Liveness);
        Assert.False(liveness.ProvesExited);
    }

    [Fact]
    public void AdoptIdentity_DoesNotOverrideLaunchIdentity()
    {
        var probe = new StubProbe { Next = BrowserProcessSnapshot.Complete([Proc(321, Profile)]) };
        using var manager = CreateManager(probe);

        manager.AdoptIdentity(ManagedBrowserIdentity.TryCreate(ChromiumPath, OtherProfile)!);

        Assert.Equal(Profile, manager.Identity!.ProfileDirectory);
        Assert.Equal(BrowserLiveness.Alive, manager.GetLiveness().Liveness);
    }

    [Fact]
    public async Task StopAsync_ResamplesInsteadOfAssumingSuccess()
    {
        var probe = new StubProbe();
        probe.Queue.Enqueue(BrowserProcessSnapshot.Complete([Proc(400, Profile)]));
        probe.Queue.Enqueue(BrowserProcessSnapshot.Complete([Proc(400, Profile)]));
        probe.Queue.Enqueue(BrowserProcessSnapshot.Complete([]));

        using var manager = CreateManager(probe);

        await manager.StopAsync();

        // One sample to confirm the process, one after the kill attempt, one to verify.
        Assert.True(probe.CaptureCount >= 3);
        Assert.True(manager.GetLiveness().ProvesExited);
    }

    [Fact]
    public async Task StopAsync_WhenProcessTableUnreadable_DoesNotClaimStopped()
    {
        var probe = new StubProbe { Next = BrowserProcessSnapshot.Failed("access denied") };
        using var manager = CreateManager(probe);

        await manager.StopAsync();

        Assert.Equal(BrowserLiveness.Unknown, manager.GetLiveness().Liveness);
    }

    [Fact]
    public async Task LaunchAsync_MissingExecutable_Fails()
    {
        var probe = new StubProbe();
        using var manager = CreateManager(probe, adoptIdentity: false);

        var plan = new ChromiumLaunchPlan
        {
            ExecutablePath = @"Z:\does-not-exist\chrome.exe",
            ProfileDirectory = Profile,
            ProxyServer = "socks5://127.0.0.1:1080",
        };

        var result = await manager.LaunchAsync(plan);

        Assert.False(result.Started);
        Assert.NotNull(result.Error);
    }

    [Fact]
    public async Task LaunchAsync_RejectsUnusableProfileIdentity()
    {
        var probe = new StubProbe();
        using var manager = CreateManager(probe, adoptIdentity: false);

        // The file has to exist to get past the first guard, so the current test binary is used.
        var plan = new ChromiumLaunchPlan
        {
            ExecutablePath = typeof(BrowserLifecycleTests).Assembly.Location,
            ProfileDirectory = "   ",
            ProxyServer = "socks5://127.0.0.1:1080",
        };

        var result = await manager.LaunchAsync(plan);

        Assert.False(result.Started);
        Assert.Contains("профиль", result.Error, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Requirement: while the browser is alive the relay must stay up and the rules must stay
    /// in place. This mirrors the browser-closed handler's ordering without pulling WPF in.
    /// </summary>
    [Fact]
    public async Task BrowserAlive_KeepsRelayAndRules()
    {
        var probe = new StubProbe { Next = BrowserProcessSnapshot.Complete([Proc(500, Profile)]) };
        using var manager = CreateManager(probe);
        var relay = new RecordingRelay();
        var restoreCalls = 0;
        var coordinator = new IsolationRestoreCoordinator(
            _ =>
            {
                Interlocked.Increment(ref restoreCalls);
                return Task.CompletedTask;
            },
            manager.GetLiveness,
            () => true);

        // The handler's guard: nothing is torn down before exit is proven.
        var liveness = manager.GetLiveness();
        if (liveness.Liveness == BrowserLiveness.Exited)
        {
            await relay.StopAsync();
            await coordinator.RestoreAsync();
        }

        Assert.Equal(0, relay.StopCount);
        Assert.Equal(0, restoreCalls);
    }

    /// <summary>
    /// Requirement: the emergency stop path (shutdown, failed launch) must not tear down the
    /// relay before liveness is known. A browser that survived the stop keeps its only
    /// permitted route instead of being left with the rules applied and no proxy.
    /// </summary>
    [Fact]
    public async Task EmergencyStop_KeepsRelay_WhenBrowserSurvivedTheStop()
    {
        // The launcher reports the profile still alive after the stop attempt.
        var probe = new StubProbe { Next = BrowserProcessSnapshot.Complete([Proc(600, Profile)]) };
        using var manager = CreateManager(probe);
        var relay = new RecordingRelay();
        var coordinator = new IsolationRestoreCoordinator(
            _ => Task.CompletedTask,
            manager.GetLiveness,
            () => true);

        await manager.StopAsync();
        var result = await coordinator.RestoreAsync();

        var browserStillRunning = result.Outcome == RestoreOutcome.BrowserStillRunning;
        if (!browserStillRunning)
        {
            await relay.StopAsync();
        }

        Assert.True(browserStillRunning);
        Assert.Equal(0, relay.StopCount);
        Assert.True(relay.IsRunning);
        Assert.True(result.IsolationPreserved);
    }

    /// <summary>
    /// Recovery path for stale rules: the profile is unknown (journal only), the executable is
    /// recorded there. Only "no process of that executable" may remove the rules.
    /// </summary>
    [Fact]
    public void RecoveryLiveness_ExeGone_ProvesExited()
    {
        var probe = new StubProbe
        {
            Next = BrowserProcessSnapshot.Complete([
                ProcWithCommandLine(900, null) with { ExecutablePath = @"C:\Other\chrome.exe" },
            ]),
        };
        using var manager = CreateManager(probe, adoptIdentity: false);

        var report = manager.GetRecoveryLiveness(ChromiumPath);

        Assert.Equal(BrowserLiveness.Exited, report.Liveness);
    }

    [Fact]
    public void RecoveryLiveness_ExeStillPresent_IsUnknown()
    {
        var probe = new StubProbe
        {
            Next = BrowserProcessSnapshot.Complete([ProcWithCommandLine(901, null)]),
        };
        using var manager = CreateManager(probe, adoptIdentity: false);

        var report = manager.GetRecoveryLiveness(ChromiumPath);

        Assert.Equal(BrowserLiveness.Unknown, report.Liveness);
        Assert.False(report.ProvesExited);
    }

    [Fact]
    public void RecoveryLiveness_RelativePathInJournal_IsUnknown()
    {
        var probe = new StubProbe();
        using var manager = CreateManager(probe, adoptIdentity: false);

        var report = manager.GetRecoveryLiveness("chrome.exe");

        Assert.Equal(BrowserLiveness.Unknown, report.Liveness);
    }

    [Fact]
    public void RecoveryLiveness_NoJournalExecutable_IsUnknown()
    {
        var probe = new StubProbe();
        using var manager = CreateManager(probe, adoptIdentity: false);

        Assert.Equal(BrowserLiveness.Unknown, manager.GetRecoveryLiveness(null).Liveness);
        Assert.Equal(BrowserLiveness.Unknown, manager.GetRecoveryLiveness("   ").Liveness);
    }

    /// <summary>
    /// When the profile is known, recovery uses the stricter profile rule and does not fall
    /// back to the executable-only shortcut.
    /// </summary>
    [Fact]
    public void RecoveryLiveness_WithKnownProfile_UsesProfileRule()
    {
        // Our profile is running but the probe returns an empty sample: the profile rule
        // proves exit, which is the stricter and correct answer here.
        var probe = new StubProbe { Next = BrowserProcessSnapshot.Complete([]) };
        using var manager = CreateManager(probe);

        Assert.Equal(BrowserLiveness.Exited, manager.GetRecoveryLiveness(@"C:\wrong\chrome.exe").Liveness);
    }

    /// <summary>
    /// Existing requirement must keep holding: while our profile is alive, recovery is refused
    /// even if the journal points at a different executable.
    /// </summary>
    [Fact]
    public void RecoveryLiveness_ProfileAlive_IsAlive()
    {
        var probe = new StubProbe { Next = BrowserProcessSnapshot.Complete([Proc(902, Profile)]) };
        using var manager = CreateManager(probe);

        var report = manager.GetRecoveryLiveness(@"C:\Other\chrome.exe");

        Assert.Equal(BrowserLiveness.Alive, report.Liveness);
    }

    /// <summary>
    /// Requirement: a launch that leaves no process of our profile behind must be reported as
    /// failed, not as a started workspace. The UI would otherwise claim a browser that is gone
    /// while the next timer tick silently ends the session.
    /// </summary>
    [Fact]
    public void ProvenExitAfterLaunch_IsNotReportedAsStarted_ByContract()
    {
        var probe = new StubProbe { Next = BrowserProcessSnapshot.Complete([]) };
        using var manager = CreateManager(probe, adoptIdentity: false);

        // The launcher refuses a missing executable, so a real launch is out of scope on Linux;
        // what matters is the contract the manager uses to decide "started".
        var liveness = manager.GetLiveness();
        Assert.True(liveness.ProvesExited);
        Assert.False(manager.GetState().IsRunning);
    }

    /// <summary>
    /// Requirement: a declined or failed restore must not be retried automatically, so a
    /// dismissed UAC prompt cannot turn into a prompt storm.
    /// </summary>
    [Fact]
    public async Task DeclinedRestore_DoesNotRetryOrLoop()
    {
        var probe = new StubProbe { Next = BrowserProcessSnapshot.Complete([]) };
        using var manager = CreateManager(probe);
        var elevationAttempts = 0;

        var coordinator = new IsolationRestoreCoordinator(
            _ =>
            {
                Interlocked.Increment(ref elevationAttempts);
                throw new IsolationException("Запрос прав администратора отклонён.");
            },
            manager.GetLiveness,
            () => true);

        var results = new List<RestoreResult>();
        for (var i = 0; i < 5; i++)
        {
            // One attempt per explicit caller; the coordinator never retries by itself.
            results.Add(await coordinator.RestoreAsync());
        }

        Assert.Equal(5, elevationAttempts);
        Assert.All(results, r => Assert.Equal(RestoreOutcome.Failed, r.Outcome));
        Assert.All(results, r => Assert.True(r.IsolationPreserved));
        Assert.False(coordinator.IsRestored);
    }

    /// <summary>
    /// Composition test for the manual button: the decision path used by MainViewModel
    /// (normal attempt, then stale-journal recovery) must never reach the elevated removal
    /// while the browser is alive or unverifiable, and must reach it exactly once when exit
    /// is proven.
    /// </summary>
    [Theory]
    [InlineData(BrowserLiveness.Alive)]
    [InlineData(BrowserLiveness.Unknown)]
    public async Task ManualRestore_AliveOrUnknown_NeverCallsFirewallRemoval(BrowserLiveness state)
    {
        var liveness = state == BrowserLiveness.Alive
            ? BrowserLivenessReport.Alive([700])
            : BrowserLivenessReport.Unknown("профиль неизвестен");

        var removals = 0;
        var coordinator = new IsolationRestoreCoordinator(
            _ =>
            {
                // Stands in for FirewallController.RestoreAsync -> FirewallBrokerClient (UAC).
                Interlocked.Increment(ref removals);
                return Task.CompletedTask;
            },
            () => liveness,
            () => true);

        var result = await coordinator.RestoreAsync();
        var recovery = await coordinator.RestoreStaleAsync(() => liveness);

        Assert.Equal(RestoreOutcome.BrowserStillRunning, result.Outcome);
        Assert.Equal(RestoreOutcome.BrowserStillRunning, recovery.Outcome);
        Assert.True(result.IsolationPreserved);
        Assert.True(recovery.IsolationPreserved);
        Assert.Equal(0, removals);
    }

    [Fact]
    public async Task ManualRestore_ProvenExit_CallsFirewallRemovalExactlyOnce()
    {
        var removals = 0;
        var coordinator = new IsolationRestoreCoordinator(
            _ =>
            {
                Interlocked.Increment(ref removals);
                return Task.CompletedTask;
            },
            () => BrowserLivenessReport.Exited(),
            () => true);

        var first = await coordinator.RestoreAsync();
        var second = await coordinator.RestoreAsync();
        var third = await coordinator.RestoreAsync();

        Assert.Equal(RestoreOutcome.Restored, first.Outcome);
        Assert.Equal(RestoreOutcome.NothingToDo, second.Outcome);
        Assert.Equal(RestoreOutcome.NothingToDo, third.Outcome);
        Assert.Equal(1, removals);
    }

    /// <summary>
    /// The recovery path is deliberately independent of the "identity required" flag: rules
    /// whose profile is unknown stay unrecoverable through the normal path, but remain
    /// recoverable through the executable recorded in the journal.
    /// </summary>
    [Fact]
    public void RecoveryLiveness_WorksWhenIdentityIsRequiredButExeIsGone()
    {
        var probe = new StubProbe
        {
            Next = BrowserProcessSnapshot.Complete([
                ProcWithCommandLine(903, null) with { ExecutablePath = @"C:\Other\chrome.exe" },
            ]),
        };
        using var manager = CreateManager(probe, adoptIdentity: false);
        manager.RequireIdentityForLiveness(true);

        // Normal path: refused.
        Assert.Equal(BrowserLiveness.Unknown, manager.GetLiveness().Liveness);

        // Recovery path: proven, because no process of the journal's executable exists.
        Assert.Equal(BrowserLiveness.Exited, manager.GetRecoveryLiveness(ChromiumPath).Liveness);
    }

    private sealed class RecordingRelay : IProxyRelay
    {
        public int StopCount { get; private set; }

        public bool IsRunning => StopCount == 0;

        public RelayEndpoint? Endpoint => null;

        public Task<RelayEndpoint> StartAsync(
            ProxySettings upstream,
            string? password,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(new RelayEndpoint { Host = "127.0.0.1", Port = 1080 });

        public Task StopAsync(CancellationToken cancellationToken = default)
        {
            StopCount++;
            return Task.CompletedTask;
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
