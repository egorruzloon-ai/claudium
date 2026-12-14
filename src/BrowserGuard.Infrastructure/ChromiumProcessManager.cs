using System.Diagnostics;
using BrowserGuard.Core.Abstractions;
using BrowserGuard.Core.Chromium;
using BrowserGuard.Core.Firewall;
using BrowserGuard.Core.Models;
using Microsoft.Extensions.Logging;

namespace BrowserGuard.Infrastructure;

/// <summary>
/// Starts and stops the browser process. Uses ProcessStartInfo.ArgumentList so arguments
/// are never re-parsed by a shell and secrets cannot leak into a command line string.
/// <para>
/// The Windows session tracks the entire relay job. Process-table inspection is used
/// to recover stale rules when the original job handle is unavailable.
/// </para>
/// </summary>
public sealed class ChromiumProcessManager : IBrowserLauncher, IDisposable
{
    private readonly ILogger<ChromiumProcessManager> _logger;
    private readonly IBrowserProcessProbe _processProbe;
    private readonly Lock _sync = new();
    private readonly HashSet<int> _knownProcessIds = [];

    private Process? _process;
    private ManagedBrowserIdentity? _identity;
    private DateTimeOffset? _startedAt;
    private readonly IProxyRelay? _relay;
    private readonly IFirewallController? _firewall;
    private bool _identityRequired;
    private bool _startedInJob;

    public ChromiumProcessManager(
        ILogger<ChromiumProcessManager> logger,
        IBrowserProcessProbe processProbe,
        IProxyRelay? relay = null,
        IFirewallController? firewall = null)
    {
        _logger = logger;
        _processProbe = processProbe;
        _relay = relay;
        _firewall = firewall;
    }

    public ManagedBrowserIdentity? Identity
    {
        get
        {
            lock (_sync)
            {
                return _identity;
            }
        }
    }

    public async Task<LaunchResult> LaunchAsync(ChromiumLaunchPlan plan, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plan);

        if (!File.Exists(plan.ExecutablePath))
        {
            return LaunchResult.Failed("Исполняемый файл Chromium не найден. Укажите путь в настройках.");
        }

        // Without a usable identity the workspace can never be proven closed, which would
        // permanently keep isolation on. Refuse the launch instead of degrading silently.
        var identity = ManagedBrowserIdentity.TryCreate(plan.ExecutablePath, plan.ProfileDirectory);
        if (identity is null)
        {
            return LaunchResult.Failed(
                "Не удалось определить профиль браузера. Изоляция не может быть гарантирована, запуск отменён.");
        }

        Directory.CreateDirectory(plan.ProfileDirectory);

        var startInfo = new ProcessStartInfo
        {
            FileName = plan.ExecutablePath,
            WorkingDirectory = Path.GetDirectoryName(plan.ExecutablePath) ?? AppContext.BaseDirectory,
            UseShellExecute = false,
        };

        foreach (var argument in plan.Arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }

        try
        {
            var process = await StartBrowserAsync(plan, startInfo, cancellationToken).ConfigureAwait(false);
            if (process is null)
            {
                return LaunchResult.Failed("Не удалось запустить Chromium.");
            }

            lock (_sync)
            {
                _identity = identity;
                _process = process;
                _startedInJob = OperatingSystem.IsWindows() && _relay is IRelayBrowserLauncher;
                _startedAt = DateTimeOffset.Now;

                // PIDs from an earlier session are meaningless now and must not be able to
                // attribute a recycled PID to this workspace.
                _knownProcessIds.Clear();
                _knownProcessIds.Add(process.Id);
            }

            process.EnableRaisingEvents = true;
            var processId = process.Id;

            if (OperatingSystem.IsWindows())
            {
                var waitStarted = Stopwatch.GetTimestamp();
                var ready = await Task.Run(() =>
                {
                    try
                    {
                        return process.WaitForInputIdle(8000);
                    }
                    catch (InvalidOperationException) when (process.HasExited)
                    {
                        return false;
                    }
                }, cancellationToken).ConfigureAwait(false);
                _logger.LogInformation("Фаза запуска Chromium input_idle: {ElapsedMs:F1} мс.",
                    Stopwatch.GetElapsedTime(waitStarted).TotalMilliseconds);
                cancellationToken.ThrowIfCancellationRequested();
                if (!ready && !process.HasExited)
                {
                    return LaunchResult.Failed("Окно Chromium не готово за отведённое время.");
                }
            }

            if (TryReadExit(process, out var launcherExitCode))
            {
                var liveness = await Task.Run(GetLiveness, cancellationToken).ConfigureAwait(false);
                if (!liveness.ProvesAlive)
                {
                    return LaunchResult.Failed(
                        $"Chromium завершился с кодом {launcherExitCode}, рабочее пространство не подтверждено.");
                }
            }

            _logger.LogInformation("Chromium запущен, PID {ProcessId}.", processId);
            return LaunchResult.Success(processId);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "Ошибка запуска Chromium.");
            return LaunchResult.Failed("Не удалось запустить Chromium. Подробности в журнале.");
        }
    }

    /// <summary>Reads the launcher exit state without ever throwing on a disposed handle.</summary>
    private static bool TryReadExit(Process process, out int exitCode)
    {
        exitCode = 0;

        try
        {
            if (!process.HasExited)
            {
                return false;
            }

            exitCode = process.ExitCode;
            return true;
        }
        catch (Exception ex) when (ex is InvalidOperationException or NotSupportedException)
        {
            // The handle was already disposed after a proven exit: nothing left to read.
            return true;
        }
    }

    /// <summary>
    /// Declares the identity to use for liveness when this process did not launch a browser.
    /// A launch in this session always wins.
    /// </summary>
    private async Task<Process?> StartBrowserAsync(
        ChromiumLaunchPlan plan, ProcessStartInfo start, CancellationToken cancellationToken)
    {
        if (!OperatingSystem.IsWindows())
        {
            return Process.Start(start);
        }

        start.FileName = WindowsPath.RequireLocalBrowserExecutable(start.FileName);
        if (_firewall is null || _relay is not IRelayBrowserLauncher launcher ||
            _relay.Endpoint?.ToProxyServerString() != plan.ProxyServer)
        {
            throw new IsolationException("Локальный ретранслятор и служба брандмауэра необходимы для запуска Chromium.");
        }

        var launchStarted = Stopwatch.GetTimestamp();
        long verifying = 0;
        long verified = 0;
        var process = await launcher.StartRelayedBrowserAsync(start, async (pid, token) =>
        {
            verifying = Stopwatch.GetTimestamp();
            await _firewall.ConfirmLaunchAsync(start.FileName, pid, token).ConfigureAwait(false);
            verified = Stopwatch.GetTimestamp();
        }, cancellationToken).ConfigureAwait(false);
        _logger.LogInformation("Фаза запуска Chromium assign_job: {ElapsedMs:F1} мс.",
            Stopwatch.GetElapsedTime(launchStarted, verifying).TotalMilliseconds);
        _logger.LogInformation("Фаза запуска Chromium verify_launch: {ElapsedMs:F1} мс.",
            Stopwatch.GetElapsedTime(verifying, verified).TotalMilliseconds);
        return process;
    }

    public void AdoptIdentity(ManagedBrowserIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(identity);

        lock (_sync)
        {
            if (_identity is not null)
            {
                return;
            }

            _identity = identity;
        }
    }

    /// <summary>
    /// Declares that applied rules exist without a known workspace identity. Liveness then
    /// reports <see cref="BrowserLiveness.Unknown"/>: a crashed session's browser may still be
    /// running, and an empty process list would otherwise look like a proven exit.
    /// </summary>
    public void RequireIdentityForLiveness(bool required)
    {
        lock (_sync)
        {
            _identityRequired = required;
        }
    }

    /// <summary>
    /// True only when no process of the managed workspace exists. A different Chromium profile,
    /// another user's browser or a different executable never counts as ours.
    /// </summary>
    public BrowserLivenessReport GetLiveness()
    {
        ManagedBrowserIdentity? identity;
        int[] knownIds;
        bool identityRequired;
        bool startedInJob;

        lock (_sync)
        {
            identity = _identity;
            knownIds = [.. _knownProcessIds];
            identityRequired = _identityRequired;
            startedInJob = _startedInJob;
        }

        if (startedInJob && _relay is IRelayBrowserLauncher launcher)
        {
            return launcher.HasActiveBrowserProcesses() switch
            {
                true => BrowserLivenessReport.Alive([], "В объекте задания Chromium ещё есть процессы."),
                false => BrowserLivenessReport.Exited("Объект задания Chromium пуст."),
                _ => BrowserLivenessReport.Unknown("Состояние объекта задания Chromium недоступно."),
            };
        }

        if (identity is null)
        {
            if (identityRequired)
            {
                return BrowserLivenessReport.Unknown(
                    "Неизвестен профиль браузера, которому принадлежат правила изоляции.");
            }

            // Nothing launched in this session and no identity was adopted.
            return BrowserLivenessReport.Exited("Браузер в этой сессии не запускался.");
        }

        var fileName = FileNameOf(identity.NormalizedExecutablePath);
        var snapshot = _processProbe.Capture([fileName]);
        var report = BrowserWorkspaceLiveness.Evaluate(identity, snapshot, knownIds);

        lock (_sync)
        {
            // A live launcher handle is stronger evidence than a transient process-table miss.
            if (report.ProvesExited && _process is { HasExited: false } process && ReferenceEquals(identity, _identity))
            {
                return BrowserLivenessReport.Alive([process.Id], "Процесс запуска Chromium ещё работает.");
            }
        }

        if (report.Liveness == BrowserLiveness.Unknown)
        {
            _logger.LogWarning("Состояние браузера не определено: {Reason}", report.Reason);
        }

        return report;
    }

    /// <summary>
    /// Liveness used only for stale rules after a reboot. If the profile is unknown but the
    /// executable recorded in the journal is known, "no process of that executable" is a sound
    /// proof of exit; anything weaker stays <see cref="BrowserLiveness.Unknown"/>.
    /// </summary>
    public BrowserLivenessReport GetRecoveryLiveness(string? journalExecutablePath)
    {
        bool useProfile;
        lock (_sync)
        {
            useProfile = _identity is not null && !_startedInJob;
        }

        if (useProfile)
        {
            return GetLiveness();
        }

        if (string.IsNullOrWhiteSpace(journalExecutablePath))
        {
            return BrowserLivenessReport.Unknown(
                "Журнал правил не содержит исполняемого файла браузера.");
        }

        if (!WindowsPath.IsAbsolute(journalExecutablePath))
        {
            return BrowserLivenessReport.Unknown(
                "Исполняемый файл в журнале правил не является абсолютным путём.");
        }

        var normalized = WindowsPath.Normalize(journalExecutablePath);
        var snapshot = _processProbe.Capture([FileNameOf(normalized)]);
        var report = BrowserWorkspaceLiveness.EvaluateExecutable(normalized, snapshot);

        // No downgrade for identityRequired: the rules are bound to this executable path, so
        // the absence of any process of that path proves that the constrained browser is gone.
        // A known profile is still stricter, and is used above when available.

        if (report.Liveness != BrowserLiveness.Exited)
        {
            _logger.LogWarning("Восстановление после перезагрузки не доказано: {Reason}", report.Reason);
        }

        return report;
    }

    public ProcessState GetState()
    {
        var liveness = GetLiveness();
        if (!liveness.ProvesAlive)
        {
            return ProcessState.NotRunning;
        }

        lock (_sync)
        {
            return new ProcessState
            {
                IsRunning = true,
                ProcessId = liveness.ProcessIds.Count > 0 ? liveness.ProcessIds[0] : null,
                StartedAt = _startedAt,
            };
        }
    }

    public async Task WaitForWorkspaceExitAsync(CancellationToken cancellationToken)
    {
        Task? launcherExit;
        lock (_sync)
        {
            launcherExit = _startedInJob && _relay is IRelayBrowserLauncher launcher
                ? launcher.WaitForBrowserJobExitAsync(cancellationToken)
                : null;
        }

        if (launcherExit is not null)
        {
            await launcherExit.ConfigureAwait(false);
            return;
        }

        lock (_sync)
        {
            launcherExit = _process?.WaitForExitAsync(cancellationToken);
        }

        if (launcherExit is not null)
        {
            await launcherExit.ConfigureAwait(false);
        }

        while (true)
        {
            var state = await Task.Run(GetLiveness, cancellationToken).ConfigureAwait(false);
            if (state.ProvesExited)
            {
                return;
            }

            if (!state.ProvesAlive)
            {
                throw new IsolationException(state.Reason ?? "Не удалось подтвердить состояние Chromium.");
            }

            foreach (var pid in state.ProcessIds)
            {
                using var process = FindProcess(pid);
                if (process is not null)
                {
                    await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
                }
            }
        }
    }

    private static Process? FindProcess(int processId)
    {
        try
        {
            return Process.GetProcessById(processId);
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        ManagedBrowserIdentity? identity;
        Process? launcher;
        int[] knownIds;
        bool startedInJob;

        lock (_sync)
        {
            startedInJob = _startedInJob;
            identity = _identity;
            launcher = _process;
            _process = null;
            _startedAt = null;
            knownIds = [.. _knownProcessIds];
        }

        if (startedInJob && _relay is IRelayBrowserLauncher relayLauncher)
        {
            using (launcher)
            {
                await relayLauncher.TerminateBrowserJobAsync(cancellationToken).ConfigureAwait(false);
            }

            return;
        }

        // Kill the tree we started first: it may be the only handle we have.
        await StopProcessAsync(launcher, cancellationToken).ConfigureAwait(false);

        if (identity is not null)
        {
            await StopRemainingWorkspaceProcessesAsync(identity, knownIds, cancellationToken)
                .ConfigureAwait(false);
        }

        // Restoring network access always requires a fresh liveness check through the broker.
    }

    private async Task StopRemainingWorkspaceProcessesAsync(
        ManagedBrowserIdentity identity,
        int[] knownIds,
        CancellationToken cancellationToken)
    {
        var fileName = FileNameOf(identity.NormalizedExecutablePath);

        for (var attempt = 0; attempt < 3; attempt++)
        {
            var snapshot = _processProbe.Capture([fileName]);
            if (!snapshot.IsComplete)
            {
                _logger.LogWarning(
                    "Не удалось перечитать список процессов при остановке: {Error}",
                    snapshot.Error);
                return;
            }

            var report = BrowserWorkspaceLiveness.Evaluate(identity, snapshot, knownIds);
            if (report.ProvesExited)
            {
                return;
            }

            if (report.Liveness == BrowserLiveness.Unknown)
            {
                _logger.LogWarning(
                    "Остались процессы, принадлежность которых не проверить ({Pids}): {Reason}",
                    string.Join(", ", report.ProcessIds),
                    report.Reason);
                return;
            }

            foreach (var pid in report.ProcessIds)
            {
                KillQuietly(pid);
            }

            try
            {
                await Task.Delay(TimeSpan.FromMilliseconds(400), cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    private async Task StopProcessAsync(Process? process, CancellationToken cancellationToken)
    {
        if (process is null)
        {
            return;
        }

        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            _logger.LogInformation("Процесс Chromium остановлен.");
        }
        catch (OperationCanceledException)
        {
            _logger.LogWarning("Процесс Chromium не завершился за 10 секунд.");
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            _logger.LogWarning(ex, "Не удалось корректно остановить Chromium.");
        }
        finally
        {
            process.Dispose();
        }
    }

    private void KillQuietly(int processId)
    {
        try
        {
            using var process = Process.GetProcessById(processId);
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException
                                       or System.ComponentModel.Win32Exception or NotSupportedException)
        {
            _logger.LogDebug(ex, "Процесс {Pid} уже завершился.", processId);
        }
    }

    private static string FileNameOf(string normalizedPath)
    {
        var index = normalizedPath.LastIndexOf('\\');
        return index < 0 ? normalizedPath : normalizedPath[(index + 1)..];
    }

    public void Dispose()
    {
        lock (_sync)
        {
            _process?.Dispose();
            _process = null;
        }
    }
}
