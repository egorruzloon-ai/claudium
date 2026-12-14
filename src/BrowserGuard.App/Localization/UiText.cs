using System.Globalization;

namespace BrowserGuard.App.Localization;

/// <summary>
/// Translates runtime messages by their Russian source text. Keeping the Russian literal as
/// the key guarantees the app never shows an empty string if a translation is missing.
/// </summary>
public static class UiText
{
    public static string T(string ru) =>
        !BrowserGuard.App.Localization.Localization.Instance.IsEnglish
            ? ru
            : English.TryGetValue(ru, out var en) ? en : ru;

    /// <summary>Reads a keyed shell string (used by view models that own their own keys).</summary>
    public static string Key(string key) => Localization.Instance.Get(key);

    public static string T(string ru, params object[] args) =>
        string.Format(CultureInfo.CurrentCulture, T(ru), args);

    private static readonly Dictionary<string, string> English = new(StringComparer.Ordinal)
    {
        ["Изоляция не применена, браузер не запущен."] =
            "Isolation was not applied and the browser was not started.",
        ["Правила изоляции сняты."] = "Isolation rules are removed.",
        ["Сетевая изоляция недоступна: помощник брандмауэра не найден. Переустановите приложение."] =
            "Network isolation is unavailable: the firewall helper was not found. Reinstall the application.",
        ["Не подключено"] = "Not connected",
        ["Настройте прокси и запустите браузер."] = "Configure the proxy and open the workspace.",
        ["Прокси не настроен"] = "Proxy is not configured",
        ["Chromium не найден"] = "Chromium not found",
        ["Проверка ещё не выполнялась"] = "No check has been run yet",
        ["Проверка не выполнялась"] = "No check has been run",
        ["Проверка подключения"] = "Connection check",
        ["IPv6 через прокси"] = "IPv6 through the proxy",
        ["Проверочные сервисы не подтвердили IPv6 через прокси. Прямой IPv6 не проверялся."] =
            "The check services did not confirm IPv6 through the proxy. Direct IPv6 was not tested.",
        ["Для проверки WebRTC нужен подтверждённый IPv4 через прокси."] =
            "The WebRTC check requires a verified IPv4 address through the proxy.",
        ["Состояние процессов Chromium не подтверждено. Правила изоляции сохранены."] =
            "Chromium process status could not be verified. Isolation rules are still in place.",
        ["WebRTC проверяется после запуска рабочего пространства под сетевой изоляцией."] =
            "WebRTC is checked after the workspace starts under network isolation.",
        ["Проверяем прокси, DNS, IPv6 и WebRTC…"] = "Checking proxy, DNS, IPv6 and WebRTC\u2026",
        ["Проверка отменена"] = "Check cancelled",
        ["Запустите проверку повторно в диагностике."] = "Run the check again from Diagnostics.",
        ["Проверка не завершена"] = "The check did not finish",
        ["Подключение готово"] = "Connection is ready",
        ["Ошибка подключения"] = "Connection error",
        ["Прокси отвечает. Можно запускать браузер."] = "The proxy responds. The workspace can be opened.",
        ["Проверьте настройки прокси."] = "Check the proxy settings.",
        ["Часть проверок не выполнена. Подробности — в списке диагностики."] =
            "Some checks did not run. See the diagnostics list.",
        ["Ошибка диагностики"] = "Diagnostics error",
        ["Не удалось выполнить проверку. Подробности в журнале."] =
            "The check could not be completed. See the log.",
        ["Проверка не удалась. Откройте журнал для подробностей."] =
            "The check failed. Open the log for details.",
        ["Подготовка запуска"] = "Preparing to open",
        ["Проверяем прокси…"] = "Checking the proxy\u2026",
        ["Запуск отменён"] = "Launch cancelled",
        ["Параметры прокси заполнены неверно."] = "The proxy settings are invalid.",
        ["Выделенный Chromium не найден. Переустановите Claudium."] =
            "The bundled Chromium could not be found. Reinstall Claudium.",
        ["Применяем сетевую изоляцию и запускаем Chromium…"] =
            "Applying network isolation and starting Chromium…",
        ["Прокси не открыл туннель к Claude за 8 секунд."] =
            "The proxy did not open a tunnel to Claude within 8 seconds.",
        ["Правила изоляции не сняты. Нажмите «Восстановить сеть»."] =
            "Isolation rules are still in place. Select Restore network.",
        ["Сначала завершите предыдущий сеанс и восстановите сеть."] =
            "Close the previous workspace and restore network access first.",
        ["Служба брандмауэра Claudium недоступна. Переустановите приложение."] =
            "The Claudium firewall service is unavailable. Reinstall Claudium.",
        ["Не удалось открыть рабочее пространство."] = "Could not open the workspace.",
        ["Прокси недоступен"] = "Proxy is unreachable",
        ["Проверьте прокси и повторите попытку."] = "Check the proxy and try again.",
        ["Запускаем локальный ретранслятор…"] = "Starting the local relay\u2026",
        ["Сетевая изоляция недоступна: помощник брандмауэра не найден."] =
            "Network isolation is unavailable: firewall helper not found.",
        ["Изоляция недоступна"] = "Isolation unavailable",
        ["Установите помощник брандмауэра и повторите запуск."] =
            "Install the firewall helper and try again.",
        ["Применяем сетевую изоляцию…"] = "Applying network isolation\u2026",
        ["Изоляция не применена"] = "Isolation was not applied",
        ["Запускаем Chromium…"] = "Starting Chromium\u2026",
        ["Chromium не запущен"] = "Chromium was not started",
        ["Не удалось запустить браузер."] = "The browser could not be started.",
        ["Браузер запущен"] = "Workspace is open",
        ["Рабочее пространство Claude открыто."] = "The Claude workspace is open.",
        ["Браузер закрыт"] = "Workspace closed",
        ["Ретранслятор остановлен, правила изоляции сняты. Можно запустить снова."] =
            "The relay is stopped and isolation rules are removed. You can open it again.",
        ["Остановлено"] = "Stopped",
        ["Браузер остановлен, правила изоляции сняты."] =
            "The browser is stopped and isolation rules are removed.",
        ["Браузер остановлен, но правила изоляции не сняты. Нажмите «Восстановить сеть»."] =
            "The browser is stopped but isolation rules remain. Press \u201cRestore network\u201d.",
        ["Не удалось корректно остановить браузер."] = "The browser could not be stopped cleanly.",
        ["Ошибка запуска"] = "Launch error",
        ["Не удалось запустить браузер. Подробности в журнале."] =
            "The browser could not be started. See the log.",
        ["Проверьте журнал и настройки."] = "Check the log and settings.",
        ["Функция недоступна"] = "Feature unavailable",
        ["Функция недоступна."] = "Feature unavailable.",
        ["Не удалось прочитать сохранённый пароль. Введите его в настройках."] =
            "The saved password could not be read. Enter it in settings.",
        ["Не удалось прочитать пароль прокси из защищённого хранилища."] =
            "The proxy password could not be read from secure storage.",
        ["Сеть восстановлена"] = "Network restored",
        ["Правила изоляции Claudium удалены. Сеть восстановлена."] =
            "Claudium isolation rules removed. The network is restored.",
        ["Правила изоляции Claudium удалены."] = "Claudium isolation rules removed.",
        ["Не удалось восстановить сеть"] = "The network could not be restored",
        ["Не удалось восстановить сеть. Подробности в журнале."] =
            "The network could not be restored. See the log.",
        ["локальный ретранслятор"] = "local relay",
        ["прямое подключение"] = "direct connection",
        ["Прокси доступен. Задержка {0} мс."] = "Proxy is reachable. Latency {0} ms.",
        ["Порт прокси должен быть числом."] = "The proxy port must be a number.",
        ["Прокси не ответил. Проверьте адрес, порт и пароль."] =
            "The proxy did not respond. Check the address, port and password.",
        ["Chromium не запустился."] = "Chromium did not start.",
        ["Chromium не найден. Установите Chromium и повторите попытку."] =
            "Chromium not found. Install Chromium and try again.",
        ["Не удалось открыть Claude. Подробности в журнале."] =
            "Claude could not be opened. See the log.",
        ["Не удалось проверить прокси. Подробности в журнале."] =
            "The proxy could not be checked. See the log.",
        ["Пароль не сохранён."] = "No password saved.",
        ["Пароль сохранён. Оставьте поле пустым, чтобы не менять."] =
            "Password saved. Leave the field empty to keep it.",
        ["Порт должен быть числом."] = "The port must be a number.",
        ["Не удалось сохранить настройки. Подробности в журнале."] =
            "Settings could not be saved. See the log.",
        ["Недоступно: помощник брандмауэра не найден рядом с приложением."] =
            "Unavailable: the firewall helper is missing next to the app.",
        ["Сетевая изоляция недоступна в этой версии."] = "Network isolation is unavailable in this build.",
        ["Применяются только собственные правила Windows Firewall с префиксом BrowserGuard-. Потребуется подтверждение UAC."] =
            "Only Claudium\u2019s own Windows Firewall rules are applied. A UAC confirmation is required.",
        ["Chromium не найден"] = "Chromium not found",
        ["Настройте прокси и запустите браузер."] = "Configure the proxy and open the workspace.",
        ["Прокси не настроен"] = "Proxy is not configured",
        ["Проверка ещё не выполнялась"] = "No check has been run yet",
        ["Обнаружены правила изоляции Claudium от предыдущего запуска ({0}). "] =
            "Claudium isolation rules from a previous run were found ({0}). ",
        ["Сеть остаётся изолированной. Нажмите «Восстановить сеть», если браузер не запущен."] =
            "The network stays isolated. Press \u201cRestore network\u201d if the browser is not running.",
        ["Правила изоляции от предыдущего запуска не сняты."] =
            "Isolation rules from a previous run are still applied.",
        ["локальный ретранслятор"] = "local relay",
        ["прямое подключение"] = "direct connection",
        ["Сетевая изоляция доступна: правила применяются через помощник с правами администратора."] =
            "Network isolation is available: rules are applied by the elevated helper.",
        ["Сетевая изоляция недоступна: помощник брандмауэра не найден рядом с приложением."] =
            "Network isolation is unavailable: the firewall helper is missing next to the app.",
        ["Проверка: {0}"] = "Check: {0}",
        ["Проверка не выполнялась"] = "No check has been run",
        ["Подключение готово"] = "Connection is ready",
        ["Ошибка подключения"] = "Connection error",
        ["Проверка не завершена"] = "The check did not finish",
        ["Прокси отвечает. Можно запускать браузер."] = "The proxy responds. You can open the workspace.",
        ["Проверьте настройки прокси."] = "Check the proxy settings.",
        ["Часть проверок не выполнена. Подробности — в списке диагностики."] =
            "Some checks did not run. See the diagnostics list.",
        ["Ошибка диагностики."] = "Diagnostics error.",
        ["Проверьте прокси и повторите попытку."] = "Check the proxy and try again.",
        ["Не удалось запустить браузер."] = "The browser could not be started.",
        ["Браузер запущен через {0} (PID {1})."] = "Workspace opened via {0} (PID {1}).",
        ["Функция недоступна."] = "Feature unavailable.",
        ["Ошибка запуска."] = "Launch error.",
        ["Браузер остановлен, правила изоляции сняты."] = "The browser is stopped and isolation rules are removed.",
        ["Браузер остановлен, но правила изоляции не сняты. Нажмите «Восстановить сеть»."] =
            "The browser is stopped but isolation rules remain. Press \u201cRestore network\u201d.",
        ["Ошибка остановки."] = "Stop error.",
        ["Ошибка при аварийной остановке."] = "Error during emergency stop.",
        ["Правила изоляции не сняты при выходе."] = "Isolation rules were not removed on exit.",
        ["Не удалось определить IPv4-адрес прокси для режима B. Проверьте адрес прокси."] =
            "Could not resolve the proxy IPv4 address for mode B. Check the proxy address.",
        ["Изоляция применена ({0} правил)."] = "Isolation applied ({0} rules).",
        ["Правила не сняты: {0} Нажмите «Восстановить сеть»."] =
            "Rules were not removed: {0} Press \u201cRestore network\u201d.",
        ["Ошибка восстановления сети."] = "Network restore error.",
        ["Не удалось прочитать пароль прокси из защищённого хранилища."] =
            "Could not read the proxy password from secure storage.",
        ["Ошибка при завершении работы после закрытия браузера."] =
            "Error during shutdown after the browser closed.",
        ["Укажите параметры прокси. Пароль хранится в Windows DPAPI."] =
            "Enter the proxy settings. The password is stored with Windows DPAPI.",
        ["Прокси не ответил. Проверьте адрес, порт и пароль."] =
            "The proxy did not respond. Check the address, port and password.",
        ["Ошибка проверки прокси в мастере."] = "Proxy check error in the wizard.",
        ["Chromium не запустился."] = "Chromium did not start.",
        ["Не удалось открыть рабочее пространство в мастере."] =
            "The workspace could not be opened from the wizard.",
        ["Не удалось открыть Claude. Подробности в журнале."] = "Claude could not be opened. See the log.",
        ["Не удалось проверить прокси. Подробности в журнале."] = "The proxy could not be checked. See the log.",
        ["Пароль не сохранён."] = "No password saved.",
        ["Пароль сохранён. Оставьте поле пустым, чтобы не менять."] =
            "Password saved. Leave the field empty to keep it.",
        ["Применяются только собственные правила Windows Firewall с префиксом BrowserGuard-. Потребуется подтверждение UAC."] =
            "Only Claudium\u2019s own Windows Firewall rules are applied. A UAC confirmation is required.",
        ["Недоступно: помощник брандмауэра не найден рядом с приложением."] =
            "Unavailable: the firewall helper is missing next to the app.",
        ["Сначала войдите в рабочее пространство Claude. Если вы уже вошли, дождитесь загрузки и нажмите «Готово» ещё раз."] =
            "Sign in to the Claude workspace first. If you already did, wait for the workspace to load and press \u201cDone\u201d again.",
        ["Проверка не выполнялась."] = "No check was run.",
        ["Успешно."] = "Success.",
        ["Ошибка."] = "Error.",
        ["Порт должен быть числом."] = "The port must be a number.",
        ["Сетевая изоляция недоступна в этой версии."] = "Network isolation is unavailable in this build.",
        ["Не удалось сохранить настройки. Подробности в журнале."] = "Settings could not be saved. See the log.",
        ["Не удалось прочитать сохранённый пароль."] = "The saved password could not be read.",
    };
}
