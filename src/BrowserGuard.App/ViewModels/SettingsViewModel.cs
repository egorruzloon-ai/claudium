using BrowserGuard.App.Localization;
using BrowserGuard.App.Services;
using BrowserGuard.Core.Abstractions;
using BrowserGuard.Core.Models;
using BrowserGuard.Core.Proxy;
using CommunityToolkit.Mvvm.ComponentModel;

namespace BrowserGuard.App.ViewModels;

public sealed record ProtocolOption(string Name, ProxyProtocol Value);

public sealed record ThemeOption(string Key, AppTheme Value)
{
    public string Name => BrowserGuard.App.Localization.UiText.Key(Key);
}

public sealed record LanguageOption(string Key, UiLanguageCode Value)
{
    public string Name => BrowserGuard.App.Localization.UiText.Key(Key);
}

public partial class SettingsViewModel : ObservableObject
{
    private readonly ISettingsRepository _settingsRepository;
    private readonly ProxyPasswordStore _passwords;
    private readonly ThemeService _theme;

    private AppSettings _settings = AppSettings.Default;

    public SettingsViewModel(
        ISettingsRepository settingsRepository,
        ProxyPasswordStore passwords,
        ThemeService theme)
    {
        _settingsRepository = settingsRepository;
        _passwords = passwords;
        _theme = theme;
    }

    public IReadOnlyList<ProtocolOption> Protocols { get; } =
    [
        new("SOCKS5", ProxyProtocol.Socks5),
        new("HTTP", ProxyProtocol.Http),
        new("HTTPS (TLS)", ProxyProtocol.Https),
    ];

    public IReadOnlyList<ThemeOption> Themes { get; } =
    [
        new("Theme.System", AppTheme.System),
        new("Theme.Light", AppTheme.Light),
        new("Theme.Dark", AppTheme.Dark),
    ];

    public IReadOnlyList<LanguageOption> Languages { get; } =
    [
        new("Lang.Russian", UiLanguageCode.Russian),
        new("Lang.English", UiLanguageCode.English),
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
    private int _themeIndex;

    [ObservableProperty]
    private int _languageIndex;

    [ObservableProperty]
    private bool _autoCheck = true;

    [ObservableProperty]
    private bool _webRtcCheck = true;

    [ObservableProperty]
    private string? _errorText;

    [ObservableProperty]
    private string? _passwordHint = UiText.Key("Settings.PasswordMissing");

    [ObservableProperty]
    private bool _isBusy;

    public async Task LoadAsync()
    {
        _settings = await _settingsRepository.LoadAsync().ConfigureAwait(true);

        Host = _settings.Proxy.Host;
        PortText = _settings.Proxy.Port.ToString();
        var protocol = string.IsNullOrWhiteSpace(Host) ? ProxyProtocol.Https : _settings.Proxy.Protocol;
        ProtocolIndex = Math.Max(0, Protocols.ToList().FindIndex(p => p.Value == protocol));
        Username = _settings.Proxy.Username ?? string.Empty;
        ThemeIndex = Math.Max(0, Themes.ToList().FindIndex(t => t.Value == _settings.Theme));
        LanguageIndex = Math.Max(0, Languages.ToList().FindIndex(l => l.Value == _settings.Language));
        AutoCheck = _settings.Network.AutoCheckOnStartup;
        WebRtcCheck = _settings.Network.WebRtcCheckEnabled;

        try
        {
            var existing = await _passwords.GetAsync(_settings.Proxy).ConfigureAwait(true);
            PasswordHint = string.IsNullOrEmpty(existing)
                ? UiText.Key("Settings.PasswordMissing")
                : UiText.Key("Settings.PasswordSaved");
        }
        catch (Exception)
        {
            PasswordHint = UiText.Key("Settings.PasswordUnreadable");
        }
    }

    public async Task<bool> TrySaveAsync(string? newPassword)
    {
        ErrorText = null;

        if (!int.TryParse(PortText?.Trim(), out var port))
        {
            ErrorText = UiText.Key("Settings.InvalidPort");
            return false;
        }

        var proxy = new ProxySettings
        {
            Host = Host?.Trim() ?? string.Empty,
            Port = port,
            Protocol = Protocols[Math.Clamp(ProtocolIndex, 0, Protocols.Count - 1)].Value,
            Username = string.IsNullOrWhiteSpace(Username) ? null : Username.Trim(),
        };

        var validation = ProxySettingsValidator.Validate(proxy);
        if (!validation.IsValid)
        {
            ErrorText = string.Join(Environment.NewLine, validation.Errors);
            return false;
        }

        // Network isolation is mandatory (ADR-13) and is enforced at launch, where a
        // missing firewall helper fails closed. Saving stays possible so the user can fix
        // the proxy or language even while the helper is unavailable.
        IsBusy = true;
        try
        {
            var settings = _settings with
            {
                Proxy = proxy,
                Theme = Themes[Math.Clamp(ThemeIndex, 0, Themes.Count - 1)].Value,
                Language = Languages[Math.Clamp(LanguageIndex, 0, Languages.Count - 1)].Value,
                Network = _settings.Network with
                {
                    AutoCheckOnStartup = AutoCheck,
                    WebRtcCheckEnabled = WebRtcCheck,
                },
            };

            var password = await _passwords.ResolveEditAsync(_settings.Proxy, proxy, newPassword).ConfigureAwait(true);
            if (proxy.HasCredentials && string.IsNullOrEmpty(password))
            {
                ErrorText = UiText.Key("Proxy.PasswordRequired");
                return false;
            }

            if (!ProxyPasswordConfirmation.Confirm(proxy, newPassword))
            {
                return false;
            }

            if (proxy.HasCredentials && !string.IsNullOrEmpty(newPassword))
            {
                await _passwords.SetAsync(proxy, newPassword).ConfigureAwait(true);
            }

            await _settingsRepository.SaveAsync(settings).ConfigureAwait(true);
            _settings = settings;

            // DESIGN.md: the shell language and theme change without restarting the app.
            LocalizationService.Apply(settings.Language);
            _theme.Apply(settings.Theme);
            return true;
        }
        catch (Exception)
        {
            ErrorText = UiText.Key("Settings.SaveError");
            return false;
        }
        finally
        {
            IsBusy = false;
        }
    }
}
