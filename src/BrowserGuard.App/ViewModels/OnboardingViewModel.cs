using BrowserGuard.App.Localization;
using BrowserGuard.App.Services;
using BrowserGuard.Core.Abstractions;
using BrowserGuard.Core.Models;
using BrowserGuard.Core.Proxy;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Extensions.Logging;

namespace BrowserGuard.App.ViewModels;

/// <summary>
/// Three-step first-run wizard: proxy, Google, Claude. Pages 2 and 3 open the official
/// Claude page in the same isolated Chromium profile; nothing is imitated or intercepted.
/// Sign-in state is confirmed by the user because no reliable non-secret signal exists.
/// </summary>
public partial class OnboardingViewModel : ObservableObject
{
    private readonly ISettingsRepository _settingsRepository;
    private readonly ProxyPasswordStore _passwords;
    private readonly IProxyProbe _probe;
    private readonly WorkspaceSession _session;
    private readonly ILogger<OnboardingViewModel> _logger;

    private AppSettings _settings = AppSettings.Default;
    private DateTimeOffset _proxyCheckedAt;

    public OnboardingViewModel(
        ISettingsRepository settingsRepository,
        ProxyPasswordStore passwords,
        IProxyProbe probe,
        WorkspaceSession session,
        ILogger<OnboardingViewModel> logger)
    {
        _settingsRepository = settingsRepository;
        _passwords = passwords;
        _probe = probe;
        _session = session;
        _logger = logger;
    }

    public IReadOnlyList<ProtocolOption> Protocols { get; } =
    [
        new("SOCKS5", ProxyProtocol.Socks5),
        new("HTTP", ProxyProtocol.Http),
        new("HTTPS (TLS)", ProxyProtocol.Https),
    ];

    [ObservableProperty]
    private string _host = string.Empty;

    [ObservableProperty]
    private string _portText = "1080";

    [ObservableProperty]
    private int _protocolIndex;

    [ObservableProperty]
    private string _username = string.Empty;

    [ObservableProperty]
    private int _pageIndex;

    [ObservableProperty]
    private bool _isBusy;

    [ObservableProperty]
    private string? _errorText;

    [ObservableProperty]
    private string _statusText = string.Empty;

    [ObservableProperty]
    private bool _workspaceOpened;

    public bool IsProxyPage => PageIndex == 0;

    public bool IsGooglePage => PageIndex == 1;

    public bool IsClaudePage => PageIndex == 2;

    public bool CanGoBack => PageIndex > 0 && !IsBusy && !WorkspaceOpened;

    partial void OnIsBusyChanged(bool value) => OnPropertyChanged(nameof(CanGoBack));

    partial void OnWorkspaceOpenedChanged(bool value) => OnPropertyChanged(nameof(CanGoBack));

    public void ObserveSession() => _session.Changed += OnWorkspaceChanged;

    public void DetachSession() => _session.Changed -= OnWorkspaceChanged;

    private void OnWorkspaceChanged()
    {
        WorkspaceOpened = _session.IsRunning;
        if (!WorkspaceOpened && PageIndex == 2 && !Finished)
        {
            PageIndex = 1;
            StatusText = string.Empty;
            ErrorText = UiText.Key("Onboarding.WorkspaceClosed");
        }
    }

    partial void OnPageIndexChanged(int value)
    {
        OnPropertyChanged(nameof(IsProxyPage));
        OnPropertyChanged(nameof(IsGooglePage));
        OnPropertyChanged(nameof(IsClaudePage));
        OnPropertyChanged(nameof(CanGoBack));
    }

    public async Task LoadAsync()
    {
        _settings = await _settingsRepository.LoadAsync().ConfigureAwait(true);
        Host = _settings.Proxy.Host;
        PortText = _settings.Proxy.Port.ToString();
        var protocol = string.IsNullOrWhiteSpace(Host) ? ProxyProtocol.Https : _settings.Proxy.Protocol;
        ProtocolIndex = Math.Max(0, Protocols.ToList().FindIndex(p => p.Value == protocol));
        Username = _settings.Proxy.Username ?? string.Empty;
    }

    public async Task TestProxyAsync(string? password, CancellationToken cancellationToken)
    {
        if (IsBusy)
        {
            return;
        }

        ErrorText = null;
        IsBusy = true;
        StatusText = BrowserGuard.App.Localization.Localization.Instance.Get("Onboarding.Checking");

        try
        {
            if (!int.TryParse(PortText?.Trim(), out var port))
            {
                ErrorText = UiText.T("Порт прокси должен быть числом.");
                return;
            }

            var settings = _settings with
            {
                Proxy = new ProxySettings
                {
                    Host = Host?.Trim() ?? string.Empty,
                    Port = port,
                    Protocol = Protocols[Math.Clamp(ProtocolIndex, 0, Protocols.Count - 1)].Value,
                    Username = string.IsNullOrWhiteSpace(Username) ? null : Username.Trim(),
                },
            };

            var validation = ProxySettingsValidator.Validate(settings.Proxy);
            if (!validation.IsValid)
            {
                ErrorText = string.Join(Environment.NewLine, validation.Errors);
                return;
            }

            var effectivePassword = await _passwords.ResolveEditAsync(_settings.Proxy, settings.Proxy, password).ConfigureAwait(true);
            if (settings.Proxy.HasCredentials && string.IsNullOrEmpty(effectivePassword))
            {
                StatusText = string.Empty;
                ErrorText = UiText.Key("Proxy.PasswordRequired");
                return;
            }

            if (!ProxyPasswordConfirmation.Confirm(settings.Proxy, password))
            {
                StatusText = string.Empty;
                return;
            }

            var probe = await _probe.ProbeAsync(settings.Proxy, effectivePassword, cancellationToken).ConfigureAwait(true);
            if (!probe.IsSuccess)
            {
                ErrorText = probe.Error ?? UiText.T("Прокси не ответил. Проверьте адрес, порт и пароль.");
                StatusText = BrowserGuard.App.Localization.Localization.Instance.Get("Onboarding.CheckFailed");
                return;
            }

            if (settings.Proxy.HasCredentials && !string.IsNullOrEmpty(password))
            {
                await _passwords.SetAsync(settings.Proxy, password).ConfigureAwait(true);
            }

            await _settingsRepository.SaveAsync(settings).ConfigureAwait(true);
            _settings = settings;
            _proxyCheckedAt = DateTimeOffset.UtcNow;

            StatusText = BrowserGuard.App.Localization.Localization.Instance.Format("Onboarding.ProxyOk", probe.Latency?.TotalMilliseconds ?? 0);
            PageIndex = 1;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "Ошибка проверки прокси в мастере.");
            ErrorText = UiText.T("Не удалось проверить прокси. Подробности в журнале.");
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task OpenWorkspaceAsync(CancellationToken cancellationToken)
    {
        ErrorText = null;
        IsBusy = true;
        StatusText = UiText.Key("Onboarding.Launching");

        try
        {
            var password = await _passwords.GetAsync(_settings.Proxy, cancellationToken);
            if (_settings.Proxy.HasCredentials && string.IsNullOrEmpty(password))
            {
                ErrorText = UiText.Key("Proxy.PasswordRequired");
                return;
            }

            // The completed proxy page supplies the launch check for a short interval.
            if (DateTimeOffset.UtcNow - _proxyCheckedAt > TimeSpan.FromSeconds(15))
            {
                var probe = await _probe.ProbeAsync(_settings.Proxy, password, cancellationToken);
                if (!probe.IsSuccess)
                {
                    ErrorText = probe.Error;
                    return;
                }

                _proxyCheckedAt = DateTimeOffset.UtcNow;
            }

            var result = await _session.StartAsync(_settings, password, cancellationToken);
            if (!result.Started)
            {
                ErrorText = result.Error is { } error ? UiText.T(error) : null;
                return;
            }

            WorkspaceOpened = true;
            PageIndex = 2;
            StatusText = UiText.Key("Onboarding.SignedInHint");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "Не удалось открыть рабочее пространство в мастере.");
            ErrorText = UiText.T("Не удалось открыть Claude. Подробности в журнале.");
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task FinishAsync()
    {
        ErrorText = null;
        if (!_session.IsRunning)
        {
            ErrorText = UiText.Key("Onboarding.WorkspaceClosed");
            return;
        }

        IsBusy = true;
        try
        {
            var confirmed = _settings with { OnboardingCompleted = true, ClaudeSignInConfirmedByUser = true };
            await _settingsRepository.SaveAsync(confirmed);
            _settings = confirmed;
            Finished = true;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Не удалось сохранить подтверждение входа в Claude.");
            ErrorText = UiText.Key("Onboarding.SaveFailed");
        }
        finally
        {
            IsBusy = false;
        }
    }

    [ObservableProperty]
    private bool _finished;

    [RelayCommand]
    private void Back()
    {
        if (CanGoBack)
        {
            PageIndex--;
        }
    }
}
