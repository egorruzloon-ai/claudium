using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Windows;
using BrowserGuard.App.Localization;
using BrowserGuard.App.Services;
using BrowserGuard.App.Views;
using BrowserGuard.Core.Abstractions;
using BrowserGuard.Core.Chromium;
using BrowserGuard.Core.Diagnostics;
using BrowserGuard.Core.Models;
using BrowserGuard.Core.Proxy;
using BrowserGuard.Infrastructure;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace BrowserGuard.App.ViewModels;

public enum AppStatus
{
    Idle = 0,
    Checking = 1,
    Ready = 2,
    Running = 3,
    Error = 4,
}

public partial class MainViewModel : ObservableObject
{
    private readonly ISettingsRepository _settingsRepository;
    private readonly ProxyPasswordStore _passwords;
    private readonly IProxyProbe _probe;
    private readonly WorkspaceSession _session;
    private readonly IConnectivityDiagnostics _diagnostics;
    private readonly IFirewallController _firewall;
    private readonly ThemeService _theme;
    private readonly IServiceProvider _services;
    private readonly ILogger<MainViewModel> _logger;
    private CancellationTokenSource _lifetime = new();

    private AppSettings _settings = AppSettings.Default;
    private bool _shuttingDown;
    private bool _onboardingCompletedHere;
    private Task? _initialization;
    private int _diagnosticRun;

    public MainViewModel(
        ISettingsRepository settingsRepository,
        ProxyPasswordStore passwords,
        IProxyProbe probe,
        WorkspaceSession session,
        IConnectivityDiagnostics diagnostics,
        IFirewallController firewall,
        ThemeService theme,
        IServiceProvider services,
        ILogger<MainViewModel> logger)
    {
        _settingsRepository = settingsRepository;
        _passwords = passwords;
        _probe = probe;
        _session = session;
        _diagnostics = diagnostics;
        _firewall = firewall;
        _theme = theme;
        _services = services;
        _logger = logger;
    }

    public ObservableCollection<DiagnosticItemViewModel> Checks { get; } = [];

    // Titles and details are kept as source strings and re-rendered on a language change,
    // so switching the shell language updates the current screen without a restart.
    private string _statusTitleSource = "Не подключено";
    private string _statusDetailSource = "Настройте прокси и запустите браузер.";

    public string StatusTitle
    {
        get => UiText.T(_statusTitleSource);
        set
        {
            if (_statusTitleSource == value)
            {
                return;
            }

            _statusTitleSource = value;
            OnPropertyChanged();
        }
    }

    public string StatusDetail
    {
        get => UiText.T(_statusDetailSource);
        set
        {
            if (_statusDetailSource == value)
            {
                return;
            }

            _statusDetailSource = value;
            OnPropertyChanged();
        }
    }

    [ObservableProperty]
    private AppStatus _status = AppStatus.Idle;

    [ObservableProperty]
    private bool _isBusy;

    [ObservableProperty]
    private bool _isRunning;

    public string ProxySummary => string.IsNullOrWhiteSpace(_settings.Proxy.Host)
        ? UiText.T("Прокси не настроен")
        : _settings.Proxy.ToString();

    [ObservableProperty]
    private string? _lastError;

    private string _lastCheckSource = "Проверка ещё не выполнялась";

    public string LastCheckText
    {
        get => UiText.T(_lastCheckSource);
        set
        {
            if (_lastCheckSource == value)
            {
                return;
            }

            _lastCheckSource = value;
            OnPropertyChanged();
        }
    }

    [ObservableProperty]
    private string _isolationHint = string.Empty;

    [ObservableProperty]
    private bool _hasPendingRestore;

    /// <summary>Current shell theme; the window follows it for the system caption.</summary>
    public AppTheme CurrentTheme => _settings.Theme;

    /// <summary>True when a syntactically valid proxy is configured. Drives the button label.</summary>
    public bool IsProxyConfigured =>
        !string.IsNullOrWhiteSpace(_settings.Proxy.Host) &&
        ProxySettingsValidator.Validate(_settings.Proxy).IsValid;

    public bool CanLaunch => !IsBusy && !IsRunning && !HasPendingRestore && !_shuttingDown;

    public bool CanCheck => !IsBusy && !IsRunning && !_shuttingDown;

    public bool CanStop => IsRunning && !IsBusy && !_shuttingDown;

    public bool CanRestore => HasPendingRestore && !IsBusy && !_shuttingDown;

    [ObservableProperty]
    private bool _isWorkspaceOpen;

    partial void OnHasPendingRestoreChanged(bool value)
    {
        LaunchCommand.NotifyCanExecuteChanged();
        RestoreNetworkCommand.NotifyCanExecuteChanged();
    }

    public void AdoptOnboardingWorkspace() => _onboardingCompletedHere = true;

    public Task InitializeAsync() => _initialization = InitializeCoreAsync();

    private async Task InitializeCoreAsync()
    {
        await ReloadSettingsAsync();
        if (_shuttingDown)
        {
            return;
        }

        _session.Changed += UpdateSessionState;
        UpdateSessionState();
        if (_session.IsRunning)
        {
            ShowRunningStatus();
            if (_settings.Network.WebRtcCheckEnabled)
            {
                await RunChecksAsync(background: true, cancellationToken: _session.ExitToken);
            }

            return;
        }

        if (HasPendingRestore)
        {
            IsolationHint = UiText.T("Правила изоляции от предыдущего запуска не сняты.");
            return;
        }

        if (_onboardingCompletedHere || !IsProxyConfigured)
        {
            return;
        }

        if (_settings.Browser.AutoStartWorkspace && ChromiumLocator.FindWorkspaceExecutable() is not null)
        {
            await LaunchCoreAsync(checkAfterLaunch: _settings.Network.AutoCheckOnStartup);
        }
        else if (_settings.Network.AutoCheckOnStartup)
        {
            await CheckCommand.ExecuteAsync(null);
        }
    }

    private void UpdateSessionState()
    {
        var wasRunning = IsRunning;
        IsRunning = _session.IsRunning;
        IsWorkspaceOpen = IsRunning;
        HasPendingRestore = !IsRunning && _session.HasPendingRules;
        if (_session.IsolationDetails is { } details && IsRunning)
        {
            IsolationHint = details;
        }

        if (wasRunning && !IsRunning && !IsBusy && !_shuttingDown)
        {
            Status = HasPendingRestore ? AppStatus.Error : AppStatus.Ready;
            StatusTitle = "Браузер закрыт";
            StatusDetail = HasPendingRestore
                ? "Правила изоляции не сняты. Нажмите «Восстановить сеть»."
                : "Можно запустить снова.";
        }
    }

    private void ShowRunningStatus()
    {
        Status = AppStatus.Running;
        StatusTitle = "Браузер запущен";
        StatusDetail = "Рабочее пространство Claude открыто.";
    }

    public async Task ReloadSettingsAsync()
    {
        _settings = await _settingsRepository.LoadAsync().ConfigureAwait(true);
        _theme.Apply(_settings.Theme);
        LocalizationService.Apply(_settings.Language);
        OnPropertyChanged(nameof(CurrentTheme));

        OnPropertyChanged(nameof(ProxySummary));
        OnPropertyChanged(nameof(IsProxyConfigured));

        if (!HasPendingRestore)
        {
            IsolationHint = _firewall.IsSupported
                ? UiText.T("Сетевая изоляция доступна через службу брандмауэра Claudium.")
                : UiText.T("Служба брандмауэра Claudium недоступна. Проверьте установку.");
        }

        // The language may have changed in the settings panel: re-render the status block.
        OnPropertyChanged(nameof(StatusTitle));
        OnPropertyChanged(nameof(StatusDetail));
        OnPropertyChanged(nameof(LastCheckText));
    }

    partial void OnIsBusyChanged(bool value)
    {
        LaunchCommand.NotifyCanExecuteChanged();
        CheckCommand.NotifyCanExecuteChanged();
        StopCommand.NotifyCanExecuteChanged();
        RestoreNetworkCommand.NotifyCanExecuteChanged();
    }

    partial void OnIsRunningChanged(bool value)
    {
        if (!value)
        {
            IsWorkspaceOpen = false;
        }

        LaunchCommand.NotifyCanExecuteChanged();
        CheckCommand.NotifyCanExecuteChanged();
        StopCommand.NotifyCanExecuteChanged();
    }

    [RelayCommand(CanExecute = nameof(CanCheck))]
    private Task CheckAsync(CancellationToken cancellationToken) =>
        RunChecksAsync(background: false, cancellationToken: cancellationToken);

    private async Task RunChecksAsync(bool background, DiagnosticsRequest? startupRequest = null,
        CancellationToken cancellationToken = default)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token, cancellationToken);
        var run = ++_diagnosticRun;
        if (!background)
        {
            Checks.Clear();
            LastError = null;
            IsBusy = true;
            Status = AppStatus.Checking;
            StatusTitle = "Проверка подключения";
            StatusDetail = "Проверяем прокси, DNS, IPv6 и WebRTC…";
        }

        try
        {
            var request = startupRequest;
            if (request is null)
            {
                var settings = _settings;
                var password = await _passwords.GetAsync(settings.Proxy, stop.Token);
                if (settings.Proxy.HasCredentials && string.IsNullOrEmpty(password))
                {
                    LastError = UiText.Key("Proxy.PasswordRequired");
                    Status = AppStatus.Error;
                    StatusTitle = "Прокси недоступен";
                    StatusDetail = LastError;
                    return;
                }

                request = new DiagnosticsRequest
                {
                    Proxy = settings.Proxy,
                    Password = password,
                    ChromiumPath = background ? _session.ChromiumPath : null,
                    WebRtcEnabled = settings.Network.WebRtcCheckEnabled,
                };
            }

            IProgress<DiagnosticCheck>? progress = background ? null : new Progress<DiagnosticCheck>(check =>
            {
                if (run == _diagnosticRun && !stop.IsCancellationRequested && !_shuttingDown)
                {
                    Checks.Add(new DiagnosticItemViewModel(check));
                }
            });
            var report = await _diagnostics.RunAsync(request, stop.Token, progress);

            if (_shuttingDown || run != _diagnosticRun)
            {
                return;
            }

            ++_diagnosticRun;
            ApplyChecks(report.Checks);

            LastCheckText = report.CompletedAt is { } completed
                ? string.Format("Проверка: {0}", completed.ToString("dd.MM.yyyy HH:mm:ss"))
                : "Проверка не выполнялась";

            if (report.Find(DiagnosticKeys.Isolation)?.Details is { Length: > 0 } isolationDetails)
            {
                IsolationHint = isolationDetails;
            }

            if (background)
            {
                return;
            }

            Status = report.Overall switch
            {
                CheckState.Success => AppStatus.Ready,
                CheckState.Failure => AppStatus.Error,
                _ => AppStatus.Idle,
            };

            StatusTitle = report.Overall switch
            {
                CheckState.Success => "Подключение готово",
                CheckState.Failure => "Ошибка подключения",
                _ => "Проверка не завершена",
            };

            var firstFailure = report.Checks.FirstOrDefault(c => c.State == CheckState.Failure);
            StatusDetail = report.Overall switch
            {
                CheckState.Success => "Прокси отвечает. Можно запускать браузер.",
                CheckState.Failure => firstFailure?.Details ?? UiText.T("Проверьте настройки прокси."),
                _ => "Часть проверок не выполнена. Подробности — в списке диагностики.",
            };

            if (report.Overall == CheckState.Failure)
            {
                LastError = firstFailure?.Details;
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
            if (!background && !_shuttingDown)
            {
                Status = AppStatus.Idle;
                StatusTitle = "Проверка отменена";
                StatusDetail = "Запустите проверку повторно в диагностике.";
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Ошибка диагностики.");
            if (background)
            {
                return;
            }

            Status = AppStatus.Error;
            StatusTitle = "Ошибка диагностики";
            StatusDetail = "Не удалось выполнить проверку. Подробности в журнале.";
            LastError = UiText.T("Проверка не удалась. Откройте журнал для подробностей.");
        }
        finally
        {
            if (!background)
            {
                IsBusy = false;
            }
        }
    }

    [RelayCommand(CanExecute = nameof(CanLaunch))]
    private Task LaunchAsync() => LaunchCoreAsync(checkAfterLaunch: false);

    private async Task LaunchCoreAsync(bool checkAfterLaunch)
    {
        LastError = null;
        IsBusy = true;
        Status = AppStatus.Checking;
        StatusTitle = "Подготовка запуска";
        StatusDetail = "Проверяем прокси…";

        DiagnosticsRequest? startupRequest = null;
        CancellationToken sessionEnding = default;
        try
        {
            var settings = _settings;
            var validation = ProxySettingsValidator.Validate(settings.Proxy);
            if (!validation.IsValid)
            {
                ShowLaunchError(string.Join(Environment.NewLine, validation.Errors));
                return;
            }

            var password = await _passwords.GetAsync(settings.Proxy, _lifetime.Token);
            if (settings.Proxy.HasCredentials && string.IsNullOrEmpty(password))
            {
                ShowLaunchError(UiText.Key("Proxy.PasswordRequired"));
                return;
            }

            var probing = Stopwatch.GetTimestamp();
            var probe = await _probe.ProbeAsync(settings.Proxy, password, _lifetime.Token);
            _logger.LogInformation("Фаза запуска Chromium proxy_probe: {ElapsedMs:F1} мс.",
                Stopwatch.GetElapsedTime(probing).TotalMilliseconds);
            if (!probe.IsSuccess)
            {
                ShowLaunchError(probe.Error ?? "Прокси недоступен.");
                return;
            }

            var probedAt = Stopwatch.GetTimestamp();
            StatusDetail = "Применяем сетевую изоляцию и запускаем Chromium…";
            var result = await _session.StartAsync(settings, password, _lifetime.Token);
            UpdateSessionState();
            if (!result.Started)
            {
                ShowLaunchError(result.Error ?? "Не удалось запустить браузер.");
                return;
            }

            ShowRunningStatus();
            if (checkAfterLaunch || settings.Network.WebRtcCheckEnabled)
            {
                sessionEnding = _session.ExitToken;
                startupRequest = new DiagnosticsRequest
                {
                    Proxy = settings.Proxy,
                    Password = password,
                    WebRtcEnabled = settings.Network.WebRtcCheckEnabled,
                    ChromiumPath = _session.ChromiumPath,
                    RecentProxyProbe = Stopwatch.GetElapsedTime(probedAt) <= TimeSpan.FromSeconds(30) ? probe : null,
                };
            }
        }
        catch (OperationCanceledException) when (_lifetime.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Ошибка запуска.");
            UpdateSessionState();
            ShowLaunchError("Не удалось запустить браузер. Подробности в журнале.");
        }
        finally
        {
            IsBusy = false;
        }

        if (startupRequest is not null && !_shuttingDown)
        {
            await RunChecksAsync(background: true, startupRequest, sessionEnding);
        }
    }

    private void ShowLaunchError(string error)
    {
        Status = AppStatus.Error;
        StatusTitle = "Запуск отменён";
        StatusDetail = error;
        LastError = UiText.T(error);
    }

    [RelayCommand(CanExecute = nameof(CanStop))]
    private async Task StopAsync()
    {
        IsBusy = true;
        try
        {
            var result = await _session.StopAsync();
            ApplyRestoreResult(result);
            switch (result.Outcome)
            {
                case RestoreOutcome.Restored:
                    Status = AppStatus.Ready;
                    StatusTitle = "Остановлено";
                    StatusDetail = "Браузер остановлен, правила изоляции сняты.";
                    break;

                case RestoreOutcome.BrowserStillRunning:
                    Status = AppStatus.Error;
                    StatusTitle = "Браузер ещё работает";
                    StatusDetail = result.Message ?? "Сеть остаётся изолированной.";
                    LastError = result.Message;
                    break;

                case RestoreOutcome.Failed:
                    Status = AppStatus.Error;
                    StatusTitle = "Остановлено";
                    StatusDetail = "Браузер остановлен, но правила изоляции не сняты. Нажмите «Восстановить сеть».";
                    LastError = result.Message;
                    break;

                default:
                    Status = AppStatus.Ready;
                    StatusTitle = "Остановлено";
                    StatusDetail = "Браузер остановлен.";
                    break;
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Ошибка остановки.");
            LastError = UiText.T("Не удалось корректно остановить браузер.");
            Status = AppStatus.Error;
        }
        finally
        {
            IsBusy = false;
        }
    }

    /// <summary>
    /// Settings and diagnostics open as modal panels inside the main window (ADR-14):
    /// no extra window, no extra taskbar entry, Esc returns to the previous screen.
    /// </summary>
    [ObservableProperty]
    private object? _overlayContent;

    [RelayCommand]
    private async Task OpenSettingsAsync()
    {
        var viewModel = _services.GetRequiredService<SettingsViewModel>();
        await viewModel.LoadAsync().ConfigureAwait(true);

        var view = new SettingsView(viewModel);
        view.CloseRequested += (_, _) => CloseOverlay();
        view.Saved += async (_, _) => await ReloadSettingsAsync().ConfigureAwait(true);
        OpenOverlay(view);
    }

    [RelayCommand]
    private void OpenLog()
    {
        var window = new LogWindow { Owner = Application.Current.MainWindow };
        window.Show();
    }

    [RelayCommand]
    private void OpenDiagnostics()
    {
        var view = new DiagnosticsView { DataContext = this };
        view.CloseRequested += (_, _) => CloseOverlay();
        OpenOverlay(view);
    }

    [RelayCommand]
    private void CloseOverlay()
    {
        if (OverlayContent is SettingsView { IsSaving: true })
        {
            return;
        }

        if (OverlayContent is DiagnosticsView)
        {
            CheckCommand.Cancel();
        }

        OverlayContent = null;
    }

    private void OpenOverlay(object content)
    {
        OverlayContent = content;
        if (content is FrameworkElement element)
        {
            element.Focus();
        }
    }

    public async Task<bool> ShutdownAsync()
    {
        _shuttingDown = true;
        await _lifetime.CancelAsync();

        try
        {
            await Task.WhenAll(_initialization ?? Task.CompletedTask,
                LaunchCommand.ExecutionTask ?? Task.CompletedTask, CheckCommand.ExecutionTask ?? Task.CompletedTask);
            var result = await _session.StopAsync();
            ApplyRestoreResult(result);
            if (!_session.IsRunning)
            {
                _session.Changed -= UpdateSessionState;
                _lifetime.Dispose();
                return true;
            }

            LastError = result.Message;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Ошибка при выходе из Claudium.");
            LastError = UiText.T("Не удалось корректно остановить браузер.");
        }

        _lifetime.Dispose();
        _lifetime = new CancellationTokenSource();
        _shuttingDown = false;
        LaunchCommand.NotifyCanExecuteChanged();
        CheckCommand.NotifyCanExecuteChanged();
        StopCommand.NotifyCanExecuteChanged();
        RestoreNetworkCommand.NotifyCanExecuteChanged();
        return false;
    }

    private void ApplyRestoreResult(RestoreResult result)
    {
        UpdateSessionState();
        switch (result.Outcome)
        {
            case RestoreOutcome.Restored:
                IsolationHint = UiText.T("Правила изоляции сняты.");
                break;

            case RestoreOutcome.NothingToDo:
                break;

            case RestoreOutcome.BrowserStillRunning:
            case RestoreOutcome.Failed:
                HasPendingRestore = true;
                IsolationHint = string.Format(
                    "Правила не сняты: {0} Нажмите «Восстановить сеть».",
                    result.Message);
                break;
        }
    }

    [RelayCommand(CanExecute = nameof(CanRestore))]
    private async Task RestoreNetworkAsync()
    {
        LastError = null;
        IsBusy = true;
        try
        {
            var result = await _session.StopAsync(stopBrowser: false);
            ApplyRestoreResult(result);

            if (result.Outcome is RestoreOutcome.Restored or RestoreOutcome.NothingToDo)
            {
                Status = AppStatus.Idle;
                StatusTitle = "Сеть восстановлена";
                StatusDetail = "Правила изоляции Claudium удалены.";
                return;
            }

            Status = AppStatus.Error;
            StatusTitle = "Сеть остаётся изолированной";
            StatusDetail = result.Message ?? "Правила изоляции не сняты.";
            LastError = result.Message;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Ошибка восстановления сети.");
            LastError = UiText.T("Не удалось восстановить сеть. Подробности в журнале.");
            Status = AppStatus.Error;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private void ApplyChecks(IReadOnlyList<DiagnosticCheck> checks)
    {
        Checks.Clear();
        foreach (var check in checks)
        {
            Checks.Add(new DiagnosticItemViewModel(check));
        }
    }
}
