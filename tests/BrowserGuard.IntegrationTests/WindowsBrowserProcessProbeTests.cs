using BrowserGuard.Core.Chromium;
using BrowserGuard.Infrastructure;

namespace BrowserGuard.IntegrationTests;

/// <summary>
/// Validates the real CIM query used for liveness on Windows: the filter must return the
/// expected rows, and <c>ExecutablePath</c> plus <c>CommandLine</c> must be readable, because
/// the profile switch is the only reliable identity. Skipped off Windows.
/// </summary>
public sealed class WindowsBrowserProcessProbeTests
{
    [WindowsFact]
    public void Capture_KnownProcess_ReturnsPathsAndCommandLine()
    {
        var probe = new WindowsBrowserProcessProbe();

        var processName = Path.GetFileName(Environment.ProcessPath)!;
        var snapshot = probe.Capture([processName]);

        Assert.True(snapshot.IsComplete, snapshot.Error);
        var process = Assert.Single(snapshot.Processes, p => p.ProcessId == Environment.ProcessId);
        Assert.Equal(processName, process.Name, ignoreCase: true);
        Assert.False(string.IsNullOrWhiteSpace(process.ExecutablePath));
        Assert.False(string.IsNullOrWhiteSpace(process.CommandLine));
    }

    [WindowsFact]
    public void Capture_UnknownExecutableName_ReturnsEmptyCompleteSnapshot()
    {
        var probe = new WindowsBrowserProcessProbe();

        var snapshot = probe.Capture(["claudium-definitely-not-running.exe"]);

        // Empty must mean "nothing matched", not "the query failed": only the former may
        // ever be read as "the browser exited".
        Assert.True(snapshot.IsComplete, snapshot.Error);
        Assert.Empty(snapshot.Processes);
    }

    [WindowsFact]
    public void Capture_MultipleNames_MatchesEach()
    {
        var probe = new WindowsBrowserProcessProbe();

        var processName = Path.GetFileName(Environment.ProcessPath)!;
        var snapshot = probe.Capture([processName, "claudium-definitely-not-running.exe"]);

        Assert.True(snapshot.IsComplete, snapshot.Error);
        Assert.Contains(snapshot.Processes, p => p.ProcessId == Environment.ProcessId);
        Assert.All(snapshot.Processes, p => Assert.Equal(processName, p.Name, ignoreCase: true));
    }

    [WindowsFact]
    public void Capture_NoNames_IsReportedAsFailure()
    {
        var probe = new WindowsBrowserProcessProbe();

        var snapshot = probe.Capture([]);

        Assert.False(snapshot.IsComplete);
        Assert.False(string.IsNullOrWhiteSpace(snapshot.Error));
    }

    /// <summary>
    /// End-to-end identity check on real WMI: two Chromium instances with different profiles
    /// must be separated by the profile directory, which is what the restore decision rests on.
    /// Uses the local Chromium executable configured for this test.
    /// </summary>
    [WindowsFact(requiresChromium: true)]
    public void Capture_RealChromium_TwoProfiles_AreSeparatedByIdentity()
    {
        var chrome = Environment.GetEnvironmentVariable(WindowsFactAttribute.ChromiumExecutableVariable)!;
        Assert.True(Path.IsPathFullyQualified(chrome) && File.Exists(chrome) &&
            string.Equals(Path.GetFileName(chrome), "chrome.exe", StringComparison.OrdinalIgnoreCase),
            "Set CLAUDIUM_TEST_CHROMIUM_EXE to the full path of a local chrome.exe.");

        var temp = Path.Combine(Path.GetTempPath(), "claudium-identity-" + Guid.NewGuid().ToString("N"));
        var mine = Path.Combine(temp, "mine");
        var other = Path.Combine(temp, "other");

        try
        {
            using var a = Start(chrome, mine);
            using var b = Start(chrome, other);
            WaitForProcesses(TimeSpan.FromSeconds(10));

            var identity = ManagedBrowserIdentity.TryCreate(chrome, mine)!;
            var probe = new WindowsBrowserProcessProbe();
            var snapshot = probe.Capture(["chrome.exe"]);

            Assert.True(snapshot.IsComplete, snapshot.Error);
            Assert.NotEmpty(snapshot.Processes);

            var report = BrowserWorkspaceLiveness.Evaluate(identity, snapshot);

            // Our profile is running; the other one must not be attributed to us.
            Assert.Equal(BrowserLiveness.Alive, report.Liveness);
            Assert.All(report.ProcessIds, pid =>
                Assert.Contains(snapshot.Processes, p => p.ProcessId == pid));
            Assert.DoesNotContain(b.Id, report.ProcessIds);
        }
        finally
        {
            KillByProfile(mine);
            KillByProfile(other);
            TryDelete(temp);
        }
    }

    private static System.Diagnostics.Process Start(string executable, string profile)
    {
        Directory.CreateDirectory(profile);
        var startInfo = new System.Diagnostics.ProcessStartInfo
        {
            FileName = executable,
            UseShellExecute = false,
        };

        startInfo.ArgumentList.Add($"--user-data-dir={profile}");
        startInfo.ArgumentList.Add("--no-first-run");
        startInfo.ArgumentList.Add("--disable-background-networking");
        startInfo.ArgumentList.Add("--no-default-browser-check");
        startInfo.ArgumentList.Add("--headless=new");
        startInfo.ArgumentList.Add("--disable-gpu");
        startInfo.ArgumentList.Add("--app=about:blank");

        return System.Diagnostics.Process.Start(startInfo)!;
    }

    private static void WaitForProcesses(TimeSpan timeout)
    {
        var deadline = DateTimeOffset.UtcNow + timeout;
        var probe = new WindowsBrowserProcessProbe();
        while (DateTimeOffset.UtcNow < deadline)
        {
            var snapshot = probe.Capture(["chrome.exe"]);
            if (snapshot.IsComplete && snapshot.Processes.Count > 0)
            {
                // Give the browser time to spawn its helpers, so "multiple children" is covered.
                Thread.Sleep(2000);
                return;
            }

            Thread.Sleep(250);
        }
    }

    private static void KillByProfile(string profile)
    {
        var probe = new WindowsBrowserProcessProbe();
        var snapshot = probe.Capture(["chrome.exe"]);
        if (!snapshot.IsComplete)
        {
            return;
        }

        var identity = ManagedBrowserIdentity.TryCreate("chrome.exe", profile);
        if (identity is null)
        {
            return;
        }

        foreach (var process in snapshot.Processes)
        {
            if (!identity.CommandLineTargetsProfile(process.CommandLine))
            {
                continue;
            }

            try
            {
                using var p = System.Diagnostics.Process.GetProcessById(process.ProcessId);
                p.Kill(entireProcessTree: true);
            }
            catch (Exception)
            {
                // Already gone.
            }
        }
    }

    private static void TryDelete(string directory)
    {
        try
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
        catch (Exception)
        {
            // The browser may still hold a file handle; the temp directory is disposable.
        }
    }
}
