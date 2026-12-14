using Xunit;

namespace BrowserGuard.IntegrationTests;

/// <summary>
/// Marks a test that can only run on Windows. On other platforms it is reported as skipped,
/// so a Linux run never turns a platform limitation into a false failure.
/// </summary>
public sealed class WindowsFactAttribute : FactAttribute
{
    internal const string ChromiumExecutableVariable = "CLAUDIUM_TEST_CHROMIUM_EXE";

    public WindowsFactAttribute(bool requiresChromium = false)
    {
        if (!OperatingSystem.IsWindows())
        {
            Skip = "Windows-only integration test.";
        }
        else if (requiresChromium &&
                 string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(ChromiumExecutableVariable)))
        {
            Skip = $"Set {ChromiumExecutableVariable} to run this test with a local Chromium executable.";
        }
    }
}
