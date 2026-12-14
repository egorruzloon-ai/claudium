using BrowserGuard.Core.Chromium;

namespace BrowserGuard.UnitTests;

/// <summary>
/// P1 regression tests: "is the managed browser still running?" must be answered from process
/// identity (executable + exact <c>--user-data-dir</c>), never from a launcher handle. Every
/// case that cannot be proven is treated as "possibly alive" (fail closed).
/// </summary>
public sealed class BrowserWorkspaceLivenessTests
{
    private const string ChromiumPath = @"C:\Program Files\Chromium\Application\chrome.exe";
    private const string Profile = @"C:\Users\user\AppData\Local\BrowserGuard\profiles\default";
    private const string OtherProfile = @"C:\Users\user\AppData\Local\BrowserGuard\profiles\other";

    private static readonly ManagedBrowserIdentity Identity =
        ManagedBrowserIdentity.TryCreate(ChromiumPath, Profile)!;

    private static BrowserProcessInfo Process(
        int pid,
        string commandLine,
        string path = ChromiumPath,
        int parent = 0) => new()
    {
        ProcessId = pid,
        ParentProcessId = parent,
        Name = "chrome.exe",
        ExecutablePath = path,
        CommandLine = commandLine,
    };

    private static BrowserProcessInfo Renderer(int pid, int parent) =>
        Process(pid, $"\"{ChromiumPath}\" --type=renderer --user-data-dir=\"{Profile}\"", parent: parent);

    /// <summary>The main browser process with our profile.</summary>
    private static BrowserProcessInfo MainProcess(int pid) =>
        Process(pid, $"\"{ChromiumPath}\" --user-data-dir=\"{Profile}\" --proxy-server=socks5://127.0.0.1:1234");

    [Fact]
    public void LauncherHandleExited_ButMatchingProfileProcessAlive_IsAlive()
    {
        // The reported fail-open: the launcher exited because Chromium handed the second launch
        // over to the already running instance, so no handle remains for the real browser.
        var snapshot = BrowserProcessSnapshot.Complete([MainProcess(4321)]);

        var report = BrowserWorkspaceLiveness.Evaluate(Identity, snapshot, knownProcessIds: [1111]);

        Assert.Equal(BrowserLiveness.Alive, report.Liveness);
        Assert.True(report.ProvesAlive);
        Assert.False(report.ProvesExited);
        Assert.Equal([4321], report.ProcessIds);
    }

    [Fact]
    public void ChromiumWithDifferentProfile_IsNotOurs()
    {
        // Same executable, same file name, different --user-data-dir: another workspace.
        var snapshot = BrowserProcessSnapshot.Complete([
            Process(9001, $"\"{ChromiumPath}\" --user-data-dir=\"{OtherProfile}\""),
        ]);

        var report = BrowserWorkspaceLiveness.Evaluate(Identity, snapshot);

        Assert.Equal(BrowserLiveness.Exited, report.Liveness);
        Assert.True(report.ProvesExited);
    }

    [Fact]
    public void ChromiumWithDifferentProfile_AndOurProcessAlive_IsAlive()
    {
        var snapshot = BrowserProcessSnapshot.Complete([
            Process(9001, $"\"{ChromiumPath}\" --user-data-dir=\"{OtherProfile}\""),
            MainProcess(9002),
        ]);

        var report = BrowserWorkspaceLiveness.Evaluate(Identity, snapshot);

        Assert.Equal(BrowserLiveness.Alive, report.Liveness);
        Assert.Equal([9002], report.ProcessIds);
    }

    [Fact]
    public void MultipleChildProcesses_AllBelongToWorkspace()
    {
        var snapshot = BrowserProcessSnapshot.Complete([
            MainProcess(5000),
            Renderer(5001, 5000),
            Renderer(5002, 5000),
            Process(5003, $"\"{ChromiumPath}\" --type=gpu-process --user-data-dir=\"{Profile}\"", parent: 5000),
        ]);

        var report = BrowserWorkspaceLiveness.Evaluate(Identity, snapshot);

        Assert.Equal(BrowserLiveness.Alive, report.Liveness);
        Assert.Equal([5000, 5001, 5002, 5003], report.ProcessIds);
    }

    [Fact]
    public void OnlyChildProcessesRemain_StillAlive()
    {
        // The main process is gone but a renderer still holds the profile: the workspace is up.
        var snapshot = BrowserProcessSnapshot.Complete([Renderer(7001, 7000)]);

        var report = BrowserWorkspaceLiveness.Evaluate(Identity, snapshot, knownProcessIds: [7000]);

        Assert.Equal(BrowserLiveness.Alive, report.Liveness);
    }

    [Fact]
    public void BrowserExitedNormally_NoMatchingProcess_IsExited()
    {
        var snapshot = BrowserProcessSnapshot.Complete([]);

        var report = BrowserWorkspaceLiveness.Evaluate(Identity, snapshot, knownProcessIds: [5000, 5001]);

        Assert.Equal(BrowserLiveness.Exited, report.Liveness);
        Assert.True(report.ProvesExited);
    }

    [Fact]
    public void UnrelatedProcesses_DoNotKeepIsolationOn()
    {
        var snapshot = BrowserProcessSnapshot.Complete([
            new BrowserProcessInfo { ProcessId = 10, Name = "explorer.exe", ExecutablePath = @"C:\Windows\explorer.exe" },
            new BrowserProcessInfo { ProcessId = 11, Name = "msedge.exe", ExecutablePath = @"C:\Edge\msedge.exe" },
        ]);

        var report = BrowserWorkspaceLiveness.Evaluate(Identity, snapshot);

        Assert.Equal(BrowserLiveness.Exited, report.Liveness);
    }

    [Fact]
    public void ProcessTableUnavailable_IsUnknown_NotExited()
    {
        var snapshot = BrowserProcessSnapshot.Failed("WMI недоступен");

        var report = BrowserWorkspaceLiveness.Evaluate(Identity, snapshot);

        Assert.Equal(BrowserLiveness.Unknown, report.Liveness);
        Assert.False(report.ProvesExited);
        Assert.Contains("WMI", report.Reason);
    }

    [Fact]
    public void HiddenCommandLine_WithOurExecutable_IsUnknown_NotExited()
    {
        // Same executable path, switches unreadable (elevated process of another user).
        var snapshot = BrowserProcessSnapshot.Complete([
            Process(6000, commandLine: null!),
        ]);

        var report = BrowserWorkspaceLiveness.Evaluate(Identity, snapshot);

        Assert.Equal(BrowserLiveness.Unknown, report.Liveness);
        Assert.False(report.ProvesExited);
    }

    [Fact]
    public void CandidateWithHiddenPathAndCommandLine_IsUnknown()
    {
        var report = BrowserWorkspaceLiveness.Evaluate(Identity, BrowserProcessSnapshot.Complete(
            [new BrowserProcessInfo { Name = "chrome.exe", ProcessId = 345 }]));

        Assert.Equal(BrowserLiveness.Unknown, report.Liveness);
    }

    [Fact]
    public void HiddenCommandLine_ForDifferentExecutable_IsExited()
    {
        // A different executable file name cannot be our workspace, even without a command line.
        var snapshot = BrowserProcessSnapshot.Complete([
            Process(6000, commandLine: null!, path: @"C:\Other\chrome.exe"),
        ]);

        var report = BrowserWorkspaceLiveness.Evaluate(Identity, snapshot);

        Assert.Equal(BrowserLiveness.Exited, report.Liveness);
    }

    [Fact]
    public void MissingIdentity_IsUnknown()
    {
        var snapshot = BrowserProcessSnapshot.Complete([]);

        var report = BrowserWorkspaceLiveness.Evaluate(null, snapshot);

        Assert.Equal(BrowserLiveness.Unknown, report.Liveness);
        Assert.False(report.ProvesExited);
    }

    [Fact]
    public void PathComparison_IsCaseAndSeparatorInsensitive()
    {
        var snapshot = BrowserProcessSnapshot.Complete([
            Process(1234, @"c:/program files/chromium/application/CHROME.EXE --user-data-dir=c:/users/USER/appdata/local/browserguard/profiles/DEFAULT"),
        ]);

        var report = BrowserWorkspaceLiveness.Evaluate(Identity, snapshot);

        Assert.Equal(BrowserLiveness.Alive, report.Liveness);
    }

    [Fact]
    public void UnquotedProfilePath_IsRecognised()
    {
        var snapshot = BrowserProcessSnapshot.Complete([
            Process(1234, $"--user-data-dir={Profile} --proxy-server=socks5://127.0.0.1:9"),
        ]);

        var report = BrowserWorkspaceLiveness.Evaluate(Identity, snapshot);

        Assert.Equal(BrowserLiveness.Alive, report.Liveness);
    }

    [Fact]
    public void SeparateArgumentForm_IsRecognised()
    {
        var snapshot = BrowserProcessSnapshot.Complete([
            Process(1234, $"chrome.exe --user-data-dir \"{Profile}\""),
        ]);

        var report = BrowserWorkspaceLiveness.Evaluate(Identity, snapshot);

        Assert.Equal(BrowserLiveness.Alive, report.Liveness);
    }

    [Fact]
    public void ProfilePrefixCollision_IsNotOurs()
    {
        // "profiles\default2" must not match "profiles\default".
        var snapshot = BrowserProcessSnapshot.Complete([
            Process(1234, $"chrome.exe --user-data-dir=\"{Profile}2\""),
        ]);

        var report = BrowserWorkspaceLiveness.Evaluate(Identity, snapshot);

        Assert.Equal(BrowserLiveness.Exited, report.Liveness);
    }

    [Fact]
    public void ReusedPidWithoutOurProfile_DoesNotKeepIsolationOn()
    {
        // A known PID that now belongs to an unrelated browser must not look like our workspace.
        var snapshot = BrowserProcessSnapshot.Complete([
            Process(5000, $"\"{ChromiumPath}\" --user-data-dir=\"{OtherProfile}\""),
        ]);

        var report = BrowserWorkspaceLiveness.Evaluate(Identity, snapshot, knownProcessIds: [5000]);

        Assert.Equal(BrowserLiveness.Exited, report.Liveness);
    }

    [Fact]
    public void ExtractProfileDirectory_ReturnsNull_WhenSwitchAbsent()
    {
        Assert.Null(ManagedBrowserIdentity.ExtractProfileDirectory("chrome.exe --app=https://claude.ai/"));
        Assert.Null(ManagedBrowserIdentity.ExtractProfileDirectory(""));
        Assert.Null(ManagedBrowserIdentity.ExtractProfileDirectory(null));
    }

    [Fact]
    public void ExtractProfileDirectory_HandlesQuotedWholeSwitch()
    {
        var value = ManagedBrowserIdentity.ExtractProfileDirectory(
            "\"C:\\a\\chrome.exe\" \"--user-data-dir=C:\\with space\\profile\"");

        Assert.Equal(@"C:\with space\profile", value);
    }

    [Fact]
    public void TryCreate_RejectsMissingParts()
    {
        Assert.Null(ManagedBrowserIdentity.TryCreate(null, Profile));
        Assert.Null(ManagedBrowserIdentity.TryCreate(ChromiumPath, null));
        Assert.Null(ManagedBrowserIdentity.TryCreate("  ", Profile));
        Assert.Null(ManagedBrowserIdentity.TryCreate(ChromiumPath, "   "));
        Assert.NotNull(ManagedBrowserIdentity.TryCreate(ChromiumPath, Profile));
    }

    // ---- Recovery from stale rules (journal with no known profile) ----
    // The profile is lost after a crash, but the journal still records the executable. Only
    // the absence of that exact executable proves exit; everything else stays Unknown.

    [Fact]
    public void ExecutableOnly_NoProcessOfThatExe_ProvesExit()
    {
        // Only a different Chromium build is running (different executable path).
        var sample = BrowserProcessSnapshot.Complete([
            Process(700, "explorer.exe", path: @"C:\Windows\explorer.exe"),
        ]);

        var report = BrowserWorkspaceLiveness.EvaluateExecutable(ChromiumPath, sample);

        Assert.Equal(BrowserLiveness.Exited, report.Liveness);
    }

    [Fact]
    public void ExecutableOnly_SameExeProcess_IsUnknown_NotExited()
    {
        // The profile cannot be checked, so a process with our executable might own it.
        var sample = BrowserProcessSnapshot.Complete([
            Process(701, $"\"{ChromiumPath}\" --type=renderer", path: ChromiumPath),
        ]);

        var report = BrowserWorkspaceLiveness.EvaluateExecutable(ChromiumPath, sample);

        Assert.Equal(BrowserLiveness.Unknown, report.Liveness);
        Assert.False(report.ProvesExited);
    }

    [Fact]
    public void ExecutableOnly_HiddenPath_IsUnknown()
    {
        var sample = BrowserProcessSnapshot.Complete([
            Process(702, "chrome.exe", path: null!),
        ]);

        var report = BrowserWorkspaceLiveness.EvaluateExecutable(ChromiumPath, sample);

        Assert.Equal(BrowserLiveness.Unknown, report.Liveness);
    }

    [Fact]
    public void ExecutableOnly_ProcessTableUnavailable_IsUnknown()
    {
        var report = BrowserWorkspaceLiveness.EvaluateExecutable(
            ChromiumPath,
            BrowserProcessSnapshot.Failed("WMI недоступен"));

        Assert.Equal(BrowserLiveness.Unknown, report.Liveness);
    }

    [Fact]
    public void ExecutableOnly_NoExecutableInJournal_IsUnknown()
    {
        var report = BrowserWorkspaceLiveness.EvaluateExecutable(
            null,
            BrowserProcessSnapshot.Complete([]));

        Assert.Equal(BrowserLiveness.Unknown, report.Liveness);
    }
}
