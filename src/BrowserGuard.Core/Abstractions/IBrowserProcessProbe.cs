using BrowserGuard.Core.Chromium;

namespace BrowserGuard.Core.Abstractions;

/// <summary>
/// Reads the operating system process table. Implementations must report a failure instead of
/// an empty list when the table cannot be read: an empty list is proof that nothing runs.
/// </summary>
public interface IBrowserProcessProbe
{
    /// <param name="executableFileNames">
    /// Executable file names to look for, for example <c>chrome.exe</c>. Matching is
    /// case-insensitive; the probe never widens the set on its own.
    /// </param>
    BrowserProcessSnapshot Capture(IReadOnlyCollection<string> executableFileNames);
}
