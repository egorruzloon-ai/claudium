using System.Diagnostics;
using System.IO;
using BrowserGuard.Core.Abstractions;
using BrowserGuard.Core.Chromium;
using BrowserGuard.Core.Firewall;
using BrowserGuard.Core.Models;
using BrowserGuard.Infrastructure;
using Microsoft.Extensions.Logging;

namespace BrowserGuard.App.Services;

/// <summary>Owns the relay, navigation listeners, browser and rules from launch through recovery.</summary>
public sealed class WorkspaceSession
{
    private readonly IProxyRelay _relay;
    private readonly IBrowserLauncher _browser;
    private readonly IFirewallController _firewall;
    private readonly WorkspaceIdentityStore _identityStore;
    private readonly NavigationCoordinator _navigation;
    private readonly WorkspaceWindowTracker _windows;
    private readonly ILogger<WorkspaceSession> _logger;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly IsolationRestoreCoordinator _restore;

    private CancellationTokenSource? _exitWatch;
    private bool _launchAttempted;
    private bool _rulesMayExist;

    public WorkspaceSession(IProxyRelay relay, IBrowserLauncher browser, IFirewallController firewall,
        WorkspaceIdentityStore identityStore, NavigationCoordinator navigation, WorkspaceWindowTracker windows,
        ILogger<WorkspaceSession> logger)
    {
        _relay = relay;
        _browser = browser;
        _firewall = firewall;
        _identityStore = identityStore;
        _navigation = navigation;
        _windows = windows;
        _logger = logger;
        _restore = new IsolationRestoreCoordinator(_firewall.RestoreAsync, _browser.GetLiveness, () => HasPendingRules);
    }

    public event Action? Changed;
    public bool IsRunning { get; private set; }
    public bool HasPendingRules => _rulesMayExist || File.Exists(AppPaths.FirewallJournalFile);
    public string? ChromiumPath { get; private set; }
    public CancellationToken ExitToken => _exitWatch?.Token ?? new CancellationToken(canceled: true);
    public string? IsolationDetails { get; private set; }

    public async Task<LaunchResult> StartAsync(AppSettings settings, string? password, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            if (IsRunning || HasPendingRules || _relay.IsRunning)
            {
                return LaunchResult.Failed("Сначала завершите предыдущий сеанс и восстановите сеть.");
            }

            var chromium = ChromiumLocator.FindWorkspaceExecutable();
            if (chromium is null)
            {
                return LaunchResult.Failed("Выделенный Chromium не найден. Переустановите Claudium.");
            }

            if (!_firewall.IsSupported)
            {
                return LaunchResult.Failed("Служба брандмауэра Claudium недоступна. Переустановите приложение.");
            }

            string profile;
            try
            {
                profile = AppPaths.PrepareWorkspaceProfile(settings.Browser.ProfileDirectory);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                _logger.LogWarning(ex, "Не удалось подготовить профиль Claudium.");
                return LaunchResult.Failed("Не удалось подготовить внутренний профиль Claudium. Подробности в журнале.");
            }

            var identity = ManagedBrowserIdentity.TryCreate(chromium, profile);
            if (identity is null)
            {
                return LaunchResult.Failed("Не удалось определить профиль браузера.");
            }

            try
            {
                var endpoint = await _relay.StartAsync(settings.Proxy, password, cancellationToken);
                cancellationToken.ThrowIfCancellationRequested();
                var pacUrl = await _navigation.StartAsync(endpoint.Port);
                _identityStore.Save(identity);

                _restore.MarkApplied();
                _rulesMayExist = true;
                // Wait for the service's apply result before attempting compensation.
                var applying = Stopwatch.GetTimestamp();
                var isolation = await _firewall.ApplyAsync(chromium);
                _logger.LogInformation("Фаза запуска Chromium firewall_apply: {ElapsedMs:F1} мс.",
                    Stopwatch.GetElapsedTime(applying).TotalMilliseconds);
                IsolationDetails = isolation.Details;
                cancellationToken.ThrowIfCancellationRequested();

                var plan = ChromiumLaunchPlanBuilder.Create(chromium, profile, endpoint, pacUrl);
                _windows.Start();
                _launchAttempted = true;
                var result = await _browser.LaunchAsync(plan, cancellationToken);
                if (result.Started)
                {
                    var waiting = Stopwatch.GetTimestamp();
                    using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    deadline.CancelAfter(TimeSpan.FromSeconds(30));
                    try
                    {
                        await _windows.WaitForVisibleWindowAsync(deadline.Token);
                        _logger.LogInformation("Фаза запуска Chromium window_ready: {ElapsedMs:F1} мс.",
                            Stopwatch.GetElapsedTime(waiting).TotalMilliseconds);
                    }
                    catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                    {
                        result = LaunchResult.Failed("Окно Chromium не появилось за отведённое время.");
                    }
                }

                if (result.Started)
                {
                    ChromiumPath = chromium;
                    IsRunning = true;
                    StartExitWatch();
                    Changed?.Invoke();
                    return result;
                }

                _logger.LogWarning("Chromium не запущен: {Reason}", result.Error);
                return WithCleanupError(result, await EndFailedLaunchAsync());
            }
            catch (Exception ex)
            {
                var cleanup = await EndFailedLaunchAsync();
                if (ex is OperationCanceledException && !cleanup.NeedsManualRestore)
                {
                    throw;
                }

                _logger.LogWarning(ex, "Запуск рабочего пространства прерван.");
                var error = ex is IsolationException ? ex.Message : "Не удалось открыть рабочее пространство.";
                return WithCleanupError(LaunchResult.Failed(error), cleanup);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<RestoreResult> StopAsync(bool stopBrowser = true)
    {
        await _gate.WaitAsync();
        try
        {
            if (stopBrowser && !_launchAttempted && !_rulesMayExist && !_relay.IsRunning)
            {
                return new RestoreResult { Outcome = RestoreOutcome.NothingToDo };
            }

            return await EndAsync(stopBrowser);
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<RestoreResult> EndFailedLaunchAsync()
    {
        try
        {
            return await EndAsync(stopBrowser: true);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Ошибка очистки после прерванного запуска.");
            return new RestoreResult { Message = ex.Message, NeedsManualRestore = HasPendingRules };
        }
    }

    private async Task<RestoreResult> EndAsync(bool stopBrowser)
    {
        StopExitWatch();
        if (stopBrowser && _launchAttempted)
        {
            try
            {
                await Task.Run(() => _browser.StopAsync());
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Не удалось остановить Chromium.");
            }
        }

        RestoreResult result;
        try
        {
            result = await Task.Run(() => _launchAttempted
                ? _restore.RestoreAsync()
                : _restore.RestoreStaleAsync(() =>
                {
                    var path = _firewall.GetJournalExecutablePath();
                    if (path is not null && _identityStore.TryLoad() is { } stored &&
                        string.Equals(WindowsPath.Normalize(path), stored.NormalizedExecutablePath, StringComparison.OrdinalIgnoreCase))
                    {
                        _browser.AdoptIdentity(stored);
                    }

                    // Apply may have failed before writing the journal. The service still checks
                    // ownership and the actual rules while holding its operation lock.
                    return path is null && _rulesMayExist
                        ? BrowserLivenessReport.Exited("Запуск Chromium ещё не начался.")
                        : _browser.GetRecoveryLiveness(path);
                }));
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Не удалось восстановить сеть Claudium.");
            IsRunning = _launchAttempted;
            return new RestoreResult { Message = ex.Message, NeedsManualRestore = true, IsolationPreserved = true };
        }

        if (result.Outcome == RestoreOutcome.BrowserStillRunning)
        {
            IsRunning = _launchAttempted;
            if (stopBrowser && IsRunning)
            {
                StartExitWatch();
            }

            return result;
        }

        _launchAttempted = false;
        IsRunning = false;
        ChromiumPath = null;
        if (result.Outcome is RestoreOutcome.Restored or RestoreOutcome.NothingToDo)
        {
            _rulesMayExist = false;
            _identityStore.Delete();
            IsolationDetails = null;
        }

        try
        {
            _windows.Stop();
            try
            {
                await _navigation.StopAsync();
            }
            finally
            {
                await _relay.StopAsync();
            }
        }
        finally
        {
            Changed?.Invoke();
        }

        return result;
    }

    private void StartExitWatch()
    {
        _exitWatch = new CancellationTokenSource();
        _ = ObserveExitAsync(_exitWatch.Token);
    }

    private void StopExitWatch()
    {
        _exitWatch?.Cancel();
        _exitWatch?.Dispose();
        _exitWatch = null;
    }

    private async Task ObserveExitAsync(CancellationToken cancellationToken)
    {
        try
        {
            await _browser.WaitForWorkspaceExitAsync(cancellationToken);
            await _gate.WaitAsync(cancellationToken);
            try
            {
                cancellationToken.ThrowIfCancellationRequested();
                var result = await EndAsync(stopBrowser: false);
                if (result.NeedsManualRestore)
                {
                    _logger.LogWarning("Правила после выхода Chromium сохранены: {Reason}", result.Message);
                }
            }
            finally
            {
                _gate.Release();
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Не удалось подтвердить выход Chromium.");
            if (!cancellationToken.IsCancellationRequested)
            {
                IsolationDetails = "Состояние процессов Chromium не подтверждено. Правила изоляции сохранены.";
                Changed?.Invoke();
            }
        }
    }

    private static LaunchResult WithCleanupError(LaunchResult result, RestoreResult cleanup) =>
        cleanup.NeedsManualRestore
            ? LaunchResult.Failed($"{result.Error} {cleanup.Message}")
            : result;
}
