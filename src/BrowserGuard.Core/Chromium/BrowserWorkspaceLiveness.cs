namespace BrowserGuard.Core.Chromium;

using BrowserGuard.Core.Firewall;

/// <summary>
/// Decides whether the managed browser is still alive from a process-table sample.
/// <para>
/// Deliberately conservative: a missing process handle, a vanished launcher PID or an
/// unreadable table never means "closed". The only proof of exit is a complete sample in
/// which no process belongs to the managed workspace.
/// </para>
/// </summary>
public static class BrowserWorkspaceLiveness
{
    /// <summary>
    /// Classifies the sample against the managed identity.
    /// </summary>
    /// <param name="identity">Managed executable plus exact profile directory.</param>
    /// <param name="snapshot">Process table sample.</param>
    /// <param name="knownProcessIds">
    /// PIDs observed earlier for this workspace, including the launcher handle. They are only
    /// cross-checked, never used as proof of life: a reused PID must not keep isolation on.
    /// </param>
    public static BrowserLivenessReport Evaluate(
        ManagedBrowserIdentity? identity,
        BrowserProcessSnapshot snapshot,
        IReadOnlyCollection<int>? knownProcessIds = null)
    {
        ArgumentNullException.ThrowIfNull(snapshot);

        if (identity is null)
        {
            // Without an identity no process can be attributed to the workspace, so exit
            // cannot be proven either.
            return BrowserLivenessReport.Unknown("Идентификатор управляемого браузера не задан.");
        }

        if (!snapshot.IsComplete)
        {
            return BrowserLivenessReport.Unknown(
                $"Не удалось получить список процессов: {snapshot.Error}");
        }

        var alive = new List<int>();
        var unverifiable = false;

        foreach (var process in snapshot.Processes)
        {
            if (!IsCandidate(process, identity))
            {
                continue;
            }

            if (IsOwnedByWorkspace(process, identity, knownProcessIds))
            {
                alive.Add(process.ProcessId);
                continue;
            }

            // A candidate we cannot attribute: the command line was hidden from us.
            if (MayBeOwnedByWorkspace(process, identity, knownProcessIds))
            {
                unverifiable = true;
            }
        }

        if (alive.Count > 0)
        {
            alive.Sort();
            return BrowserLivenessReport.Alive(alive, "Найдены процессы управляемого рабочего пространства.");
        }

        if (unverifiable)
        {
            return BrowserLivenessReport.Unknown(
                "Не удалось проверить принадлежность процесса браузера к рабочему пространству.");
        }

        return BrowserLivenessReport.Exited();
    }

    /// <summary>
    /// Classifies the sample when the profile directory is unknown but the executable path is
    /// known (a firewall journal left behind by a crash).
    /// <para>
    /// A browser using the Claudium profile must be the executable at that path, so "no process
    /// with this exact executable" is a sound proof of exit. A process with the same executable
    /// but an unreadable path cannot be excluded, so the answer is <see cref="BrowserLiveness.Unknown"/>.
    /// </para>
    /// </summary>
    public static BrowserLivenessReport EvaluateExecutable(
        string? executablePath,
        BrowserProcessSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);

        if (string.IsNullOrWhiteSpace(executablePath))
        {
            // No executable either: nothing can be excluded.
            return BrowserLivenessReport.Unknown("Неизвестен ни профиль, ни исполняемый файл браузера.");
        }

        if (!snapshot.IsComplete)
        {
            return BrowserLivenessReport.Unknown(
                $"Не удалось получить список процессов: {snapshot.Error}");
        }

        var expected = WindowsPath.Normalize(executablePath);

        foreach (var process in snapshot.Processes)
        {
            if (process.ExecutablePath is null)
            {
                // The name matched but the path is hidden: it may be our executable.
                return BrowserLivenessReport.Unknown(
                    $"Не удалось проверить путь процесса {process.ProcessId}; выход не доказан.");
            }

            if (string.Equals(
                    WindowsPath.Normalize(process.ExecutablePath),
                    expected,
                    StringComparison.OrdinalIgnoreCase))
            {
                return BrowserLivenessReport.Unknown(
                    "Найден процесс с тем же исполняемым файлом, профиль неизвестен.");
            }
        }

        // Every candidate is a different executable: none of them can own the Claudium profile.
        return BrowserLivenessReport.Exited("Процессов этого исполняемого файла нет.");
    }

    /// <summary>
    /// Cheap pre-filter: same executable file name. A different executable (for example another
    /// Chromium build) cannot be our workspace, so it is ignored entirely.
    /// </summary>
    private static bool IsCandidate(BrowserProcessInfo process, ManagedBrowserIdentity identity)
    {
        var expected = FileNameOf(identity.NormalizedExecutablePath);
        var actual = !string.IsNullOrWhiteSpace(process.ExecutablePath)
            ? FileNameOf(process.ExecutablePath!)
            : process.Name;

        if (string.IsNullOrWhiteSpace(actual))
        {
            // No name at all: only a known PID can tie it to the workspace.
            return true;
        }

        return string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsOwnedByWorkspace(
        BrowserProcessInfo process,
        ManagedBrowserIdentity identity,
        IReadOnlyCollection<int>? knownProcessIds)
    {
        if (process.CommandLine is null)
        {
            return false;
        }

        // The exact profile directory is the identity: a Chromium started with another
        // profile is a different workspace, even if the executable path is identical.
        return identity.CommandLineTargetsProfile(process.CommandLine);
    }

    /// <summary>
    /// True when the process might still belong to us and we simply could not read enough.
    /// </summary>
    private static bool MayBeOwnedByWorkspace(
        BrowserProcessInfo process,
        ManagedBrowserIdentity identity,
        IReadOnlyCollection<int>? knownProcessIds)
    {
        if (process.CommandLine is not null)
        {
            // The command line is known and it is not ours: it is somebody else's browser.
            return false;
        }

        if (!string.IsNullOrWhiteSpace(process.ExecutablePath))
        {
            // Same executable path as ours, but the switches are hidden. This may well be a
            // helper of our own profile, so we must not claim exit.
            if (identity.MatchesExecutable(process.ExecutablePath))
            {
                return true;
            }

            // A different copy of the browser: only a known PID ties it to us.
            return knownProcessIds is not null && knownProcessIds.Contains(process.ProcessId);
        }

        // A matching executable name with both identity fields hidden cannot prove absence.
        return true;
    }

    private static string FileNameOf(string path)
    {
        var index = path.LastIndexOf('\\');
        return index < 0 ? path : path[(index + 1)..];
    }
}
