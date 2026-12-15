using System.ComponentModel;
using System.Globalization;
using System.Windows.Data;
using System.Windows.Markup;

namespace BrowserGuard.App.Localization;

public enum UiLanguage
{
    Russian = 0,
    English = 1,
}

/// <summary>
/// Shell localization. Russian is the default, English is a full alternative.
/// The Chromium profile language is independent and always en-US.
/// </summary>
public sealed class Localization : INotifyPropertyChanged
{
    public static Localization Instance { get; } = new();

    private UiLanguage _language = UiLanguage.Russian;

    public event PropertyChangedEventHandler? PropertyChanged;

    public UiLanguage Language => _language;

    public bool IsEnglish => _language == UiLanguage.English;

    /// <summary>Indexer used by XAML bindings: {ui:Tr Key}.</summary>
    public string this[string key] => Get(key);

    public void SetLanguage(UiLanguage language)
    {
        if (_language == language)
        {
            return;
        }

        _language = language;

        // An empty property name means "everything changed". WPF then re-evaluates the
        // {ui:Tr ...} indexer bindings; relying on "Item[]" alone did not refresh them.
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(string.Empty));
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs("Item[]"));
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(Language)));
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsEnglish)));
    }

    public string Get(string key) =>
        Strings.TryGetValue(key, out var pair)
            ? (_language == UiLanguage.English ? pair.En : pair.Ru)
            : key;

    public string Format(string key, params object[] args) =>
        string.Format(CultureInfo.CurrentCulture, Get(key), args);

    private static readonly Dictionary<string, (string Ru, string En)> Strings = new(StringComparer.Ordinal)
    {
        ["App.Name"] = ("Claudium", "Claudium"),
        ["Main.Diagnostics"] = ("Диагностика", "Diagnostics"),
        ["Main.OpenClaude"] = ("Открыть Claude", "Open Claude"),
        ["Main.Stop"] = ("Остановить", "Stop"),
        ["Main.Check"] = ("Проверить", "Check"),
        ["Main.RestoreNetwork"] = ("Восстановить сеть", "Restore network"),
        ["Main.Settings"] = ("Настройки", "Settings"),
        ["Main.Log"] = ("Журнал", "Log"),
        ["Main.HonestChecks"] = ("Проверки не подменяются: «не проверено» — это не успех.",
            "Checks are never faked: \u201cnot verified\u201d is not a success."),
        ["Main.ConfigureProxy"] = ("Настроить прокси", "Set up the proxy"),
        ["Main.ChangeProxyButton"] = ("Изменить прокси", "Change the proxy"),
        ["Common.Close"] = ("Закрыть", "Close"),
        ["Common.CloseGlyph"] = ("✕", "✕"),
        ["Log.WindowTitle"] = ("Журнал — Claudium", "Log — Claudium"),
        ["Onboarding.Step"] = ("Шаг {0} из {1}", "Step {0} of {1}"),
        ["Onboarding.ProxyTitle"] = ("Подключение к прокси", "Proxy connection"),
        ["Onboarding.ProxyIntro"] = ("Укажите выделенный прокси. Без рабочего прокси Claudium не открывает рабочее пространство.",
            "Enter your dedicated proxy. Claudium never opens the workspace without a working proxy."),
        ["Onboarding.Address"] = ("Адрес", "Address"),
        ["Onboarding.Port"] = ("Порт", "Port"),
        ["Onboarding.Type"] = ("Тип", "Type"),
        ["Onboarding.Login"] = ("Логин (если требуется)", "Login (if required)"),
        ["Onboarding.Password"] = ("Пароль (хранится в Windows DPAPI)", "Password (stored with Windows DPAPI)"),
        ["Onboarding.Show"] = ("Показать", "Show"),
        ["Onboarding.Hide"] = ("Скрыть", "Hide"),
        ["Onboarding.TestContinue"] = ("Проверить и продолжить", "Check and continue"),
        ["Onboarding.Back"] = ("Назад", "Back"),
        ["Onboarding.GoogleTitle"] = ("Подключите Google", "Connect Google"),
        ["Onboarding.GoogleBody"] = ("Вход выполняется на официальной странице Claude через «Continue with Google». Claudium не показывает собственных форм Google и не запрашивает пароль или код.",
            "Sign-in happens on the official Claude page through \u201cContinue with Google\u201d. Claudium shows no Google forms of its own and never asks for a password or code."),
        ["Onboarding.GoogleProfile"] = ("Профиль Chromium отдельный: он не использует ваши сессии из Chrome или Edge.",
            "The Chromium profile is separate: it does not use your Chrome or Edge sessions."),
        ["Onboarding.OpenClaudeSignIn"] = ("Открыть Claude и войти", "Open Claude and sign in"),
        ["Onboarding.ClaudeTitle"] = ("Подключите Claude", "Connect Claude"),
        ["Onboarding.ClaudeBody"] = ("Войдите в рабочее пространство Claude в открытом окне. Когда рабочий интерфейс загрузится, нажмите «Я вошёл в Claude».",
            "Sign in to the Claude workspace in the opened window. When the workspace loads, press \u201cI signed in to Claude\u201d."),
        ["Onboarding.ClaudeNoIntercept"] = ("Claudium не перехватывает токены и содержимое страниц. Если вход недоступен, приложение покажет ошибку и не будет обходить проверки.",
            "Claudium never intercepts tokens or page content. If sign-in is unavailable, the app reports an error and never bypasses checks."),
        ["Onboarding.Done"] = ("Я вошёл в Claude", "I signed in to Claude"),
        ["Onboarding.WorkspaceClosed"] = ("Откройте рабочее пространство и войдите в Claude.",
            "Open the workspace and sign in to Claude."),
        ["Onboarding.SaveFailed"] = ("Не удалось сохранить подтверждение входа.",
            "Could not save your sign-in confirmation."),
        ["Onboarding.Checking"] = ("Проверяем прокси…", "Checking the proxy\u2026"),
        ["Onboarding.ProxyOk"] = ("Прокси доступен. Задержка {0} мс.", "Proxy is reachable. Latency {0} ms."),
        ["Theme.System"] = ("Системная", "System"),
        ["Theme.Light"] = ("Светлая", "Light"),
        ["Theme.Dark"] = ("Тёмная", "Dark"),
        ["Lang.Russian"] = ("Русский", "Russian"),
        ["Lang.English"] = ("Английский", "English"),
        ["Onboarding.CheckFailed"] = ("Проверка не пройдена.", "The check did not pass."),
        ["Onboarding.Launching"] = ("Запускаем изолированный Chromium…", "Starting the isolated Chromium\u2026"),
        ["Onboarding.SignedInHint"] = ("Войдите через Google на официальной странице Claude.",
            "Sign in with Google on the official Claude page."),

        ["Settings.Title"] = ("Настройки — Claudium", "Settings — Claudium"),
        ["Settings.Proxy"] = ("Прокси", "Proxy"),
        ["Settings.AddressIpDomain"] = ("Адрес (IP или домен)", "Address (IP or domain)"),
        ["Settings.Port"] = ("Порт", "Port"),
        ["Settings.Protocol"] = ("Протокол", "Protocol"),
        ["Settings.Login"] = ("Логин", "Login"),
        ["Settings.Password"] = ("Пароль", "Password"),
        ["Settings.AutoCheck"] = ("Автоматически проверять подключение при запуске",
            "Check the connection automatically on start"),
        ["Settings.WebRtc"] = ("Проверять WebRTC после запуска защищённого сеанса",
            "Check WebRTC after the protected session starts"),
        ["Settings.Interface"] = ("Интерфейс", "Interface"),
        ["Settings.Theme"] = ("Тема", "Theme"),
        ["Settings.Language"] = ("Язык интерфейса", "Interface language"),
        ["Settings.Save"] = ("Сохранить", "Save"),
        ["Settings.Saving"] = ("Сохраняем…", "Saving…"),
        ["Settings.Cancel"] = ("Отмена", "Cancel"),

        ["Settings.SaveError"] = ("Не удалось сохранить настройки. Подробности в журнале.",
            "Settings could not be saved. See the log."),
        ["Proxy.PasswordRequired"] = ("Введите пароль для указанного прокси.", "Enter the password for this proxy."),
        ["Proxy.Automatic"] = ("Автоопределение", "Detect automatically"),
        ["Proxy.ProtocolNotDetected"] = ("Не удалось определить протокол прокси. Проверьте адрес и порт или выберите протокол вручную.",
            "Could not detect the proxy protocol. Check the address and port or select the protocol manually."),
        ["Proxy.UnencryptedPassword"] = ("Прокси {0} принимает логин и пароль без шифрования на участке от Claudium до прокси. Разрешить передачу?",
            "Proxy {0} receives your username and password without encryption between Claudium and the proxy. Allow this?"),
        ["Settings.PasswordSaved"] = ("Пароль сохранён для текущего прокси.",
            "Password saved for the current proxy."),
        ["Settings.PasswordMissing"] = ("Пароль не сохранён.", "No password saved."),
        ["Settings.PasswordUnreadable"] = ("Не удалось прочитать сохранённый пароль.",
            "The saved password could not be read."),
        ["Settings.InvalidPort"] = ("Порт должен быть числом.", "The port must be a number."),
        ["Log.Missing"] = ("Журнал ещё не создан.", "The log has not been created yet."),
        ["Log.Empty"] = ("Журнал пуст.", "The log is empty."),
        ["Log.ReadError"] = ("Не удалось прочитать журнал: {0}", "The log could not be read: {0}"),
        ["Log.AccessError"] = ("Нет доступа к журналу: {0}", "No access to the log: {0}"),
        ["Log.Title"] = ("Журнал приложения", "Application log"),
        ["Log.Refresh"] = ("Обновить", "Refresh"),
        ["Log.Note"] = ("Пароли и учётные данные в журнал не записываются.",
            "Passwords and credentials are never written to the log."),

        ["External.Title"] = ("Переход на внешний сайт", "Leaving to an external site"),
        ["External.Warning"] = ("Ссылка ведёт за пределы рабочего пространства Claudium. Внешний браузер не находится под сетевой защитой Claudium.",
            "This link leads outside the Claudium workspace. The external browser is not covered by Claudium\u2019s network protection."),
        ["External.Open"] = ("Открыть в браузере", "Open in browser"),
        ["External.Copy"] = ("Скопировать ссылку", "Copy link"),
        ["External.Cancel"] = ("Отмена", "Cancel"),
    };
}

/// <summary>XAML helper: <c>Text="{ui:Tr Main.OpenClaude}"</c>.</summary>
[MarkupExtensionReturnType(typeof(object))]
public sealed class TrExtension : MarkupExtension
{
    public TrExtension()
    {
    }

    public TrExtension(string key) => Key = key;

    [ConstructorArgument("key")]
    public string Key { get; set; } = string.Empty;

    public override object ProvideValue(IServiceProvider serviceProvider) =>
        new Binding($"[{Key}]")
        {
            Source = Localization.Instance,
            Mode = BindingMode.OneWay,
        }.ProvideValue(serviceProvider);
}
