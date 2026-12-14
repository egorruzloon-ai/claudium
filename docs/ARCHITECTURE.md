# Архитектура Claudium

## 1. Цель и границы

Claudium открывает веб-интерфейс Claude в Chromium App Mode с внутренним
профилем. Сетевой режим строится из локального relay, изоляции выделенного
Chromium, проверки запуска, диагностики и восстановления правил.
Прокси-пароль хранится в DPAPI. [Модель безопасности](../SECURITY.md).

## 2. Ключевое техническое ограничение

Chromium **не поддерживает авторизацию SOCKS5** и не принимает логин/пароль прокси
в параметрах командной строки. Подтверждено официальной документацией Chromium
(`net/docs/proxy.md`): «No authentication methods are supported for SOCKSv5 in Chrome».
Кроме того, SOCKS5 в Chromium проксирует только TCP и не может передавать UDP.

Следствие: сценарий «SOCKS5 + логин/пароль + `--proxy-server`» невозможен. Варианты
решения и рекомендуемый выбор — `docs/PROXY-AUTH.md`.

Локальный relay принимает SOCKS5 от Chromium через loopback, проверяет
принадлежность сокета к Job Object и авторизуется на внешнем прокси.

## 3. Компоненты

```mermaid
flowchart TD
    UI["Claudium.exe · WPF"]
    Session["WorkspaceSession"]
    AppPolicies["BrowserGuard.Core · модели и политики"]
    Network["BrowserGuard.Network · PAC, relay, диагностика"]
    Infra["BrowserGuard.Infrastructure · Chromium, настройки"]
    Service["ClaudiumFirewall · Windows Firewall"]
    Setup["Единый установщик · ProductSetup"]

    UI --> Session
    Session --> AppPolicies
    Session --> Network
    Session --> Infra
    Infra -->|"Именованный канал Windows"| Service
    Setup --> Service
```

### 3.1 BrowserGuard.Core (`net10.0`)

Модели и правила, не зависящие от ОС:

- `ProxySettings` (host, port, protocol, username; пароль отдельно — в секрете),
  `ProxyProtocol` (`Socks5`, `Https`, `Http`), валидация.
- `BrowserSettings` хранит настройки запуска и прежний путь для миграции профиля.
  `AppSettings` хранит тему, язык, прокси и параметры диагностики.
- `CheckState` (`NotRun`, `Success`, `Failure`), `DiagnosticCheck`, `DiagnosticReport`.
- `LaunchResult`, `ProcessState`, `IsolationState`.
- Порты (интерфейсы), реализуемые в других проектах: `ISecretStore`, `IProxyProbe`,
  `IBrowserLauncher`, `IFirewallController`, `IConnectivityDiagnostics`,
  `ISettingsRepository`, `IExternalIpProvider`.

Ядро не знает про WPF, файловую систему Windows и брандмауэр → тестируется на Linux.

### 3.2 BrowserGuard.Network

- `ProxyProbe`: TCP-доступность, проверка авторизации (SOCKS5 RFC 1929 / HTTP Basic на
  CONNECT), замер RTT.
- `LocalProxyRelay` (loopback): SOCKS5-сервер проверяет принадлежность клиента к Windows Job
  Object текущего Chromium и соединяется с upstream SOCKS5/HTTPS с
  авторизацией. Только TCP, только `127.0.0.1`, случайный порт, ограничение числа соединений.
- `ExternalIpChecker` и `DnsResolverProbe` получают адреса через прокси.
  `ConnectivityDiagnostics` собирает результаты.
- `WebRtcProbe`: локальная страница + headless Chromium, сбор ICE-кандидатов, приём результата
  локальным HTTP-эндпоинтом с одноразовым токеном.
- Все сетевые операции через `HttpClient`/`Socket` с таймаутами и отменой.

### 3.3 BrowserGuard.Security (`net10.0-windows`)

- `DpapiSecretStore`: `ProtectedData.Protect` (CurrentUser) + дополнительная энтропия,
  файл `%LOCALAPPDATA%\BrowserGuard\secrets.dat`, права только для текущего пользователя.
- `SecretRedactor`: удаление логина/пароля/токенов из строк логов и сообщений об ошибках.
- Проверка: в `config.json`, логах, журнале и отчётах нет секретов — отдельный тест.

### 3.4 BrowserGuard.Infrastructure

- `JsonSettingsRepository`: `%LOCALAPPDATA%\BrowserGuard\config.json`, без секретов,
  атомарная запись (временный файл + замена).
- `ChromiumLocator`: выделенный Chromium в Program Files по пути из конфигурации
  службы Claudium. Установщик обновляет его вместе с продуктом.
- `ChromiumProcessManager`: запуск с параметрами, отслеживание дерева процессов, штатное
  завершение, обнаружение падения.
- `FirewallController` запрашивает применение и снятие правил Claudium у службы.
- `AppLogging` настраивает файловый журнал Serilog.

### 3.5 BrowserGuard.FirewallBroker

Диспетчер служб Windows запускает `BrowserGuard.FirewallBroker.exe` как
`ClaudiumFirewall`. Канал принимает локальные запросы от установленного
`Claudium.exe`. Служба определяет SID пользователя по токену клиента и
проверяет запрос относительно пути выделенного Chromium.

- `Apply` применяет изоляцию с доступом только через loopback.
- `VerifyLaunch` подтверждает действующие правила и путь процесса до возобновления.
- `GetStatus` возвращает состояние правил.
- `Remove` снимает правила после доказанного выхода Chromium.

Журнал прежних правил используется для восстановления после обновления или сбоя.
[Установка и границы службы](FIREWALL-SERVICE.md).

### 3.5a Диагностика (Этап 2)

- `ConnectivityDiagnostics` запускает пробу прокси и проверку изоляции параллельно.
  После пробы независимо идут IPv4, IPv6 и DNS. Результаты поступают по мере
  готовности в рамках общего бюджета. При отказе прокси зависимые проверки
  получают статус `NotRun`.
- `ExternalIpChecker` — 3 сервиса IPv4 и 3 сервиса IPv6, только бесплатные API без ключей.
- `DnsResolverProbe` — EDNS-сервис, показывает резолвер на стороне прокси; метод ограничен
  и это явно отражено в тексте проверки.
- `WebRtcProbe` запускает скрытый Chromium с временным профилем после открытия
  защищённого сеанса. Он использует действующий relay и проходит `VerifyLaunch`
  перед возобновлением процесса.
  Страница собирает ICE-кандидатов. Локальный сервер привязывает отчёт к пути
  конкретного запуска и проверяет Windows Job Object. После завершения сбора
  проба сравнивает публичные адреса с выходом прокси. Таймаут и некорректный отчёт
  дают `NotRun`. Пустой валидный отчёт означает, что в этом прогоне кандидаты
  не наблюдались.
- `IDiagnosticStateStore` (Infrastructure, `state/diagnostics.json`) хранит базовый IPv4
  для детекта смены адреса.

### 3.5b Протокол помощника

- `BrokerJson` — единый JSON-контракт приложения и помощника (enum строками, числа
  принимаются). Расхождение контракта уже приводило к отказу изоляции на Windows.
- `BrokerFraming` — сообщение с 4-байтовой длиной: у именованного канала нет переносимого
  half-close, чтение «до конца потока» зависает.

### 3.6 BrowserGuard.App

WPF + MVVM (`CommunityToolkit.Mvvm`), DI (`Microsoft.Extensions.DependencyInjection`),
асинхронные команды, отмена, состояние UI. Экраны: главный, настройки, диагностика, журнал.
Темы: светлая/тёмная, системная по умолчанию.

## 4. Поток «Запустить браузер»

1. Загрузить настройки и прочитать секрет через DPAPI по адресу, порту, протоколу
   и логину прокси.
2. Валидировать прокси-параметры (формат, диапазон порта, протокол).
3. Подтвердить туннель прокси к `claude.ai:443` за 8 секунд. Дополнительная
   диагностика может использовать свежий результат для тех же реквизитов и
   выполняется с общим бюджетом 12 секунд и поддержкой отмены.
4. Запустить локальный relay на `127.0.0.1:<random>`, поднять upstream-соединение.
5. Применить правила режима A. Создать процесс Chromium приостановленным и
   добавить его в Windows Job Object. Служба под закрытым замком сверяет
   путь процесса, журнал и фактические правила.
6. Возобновить Chromium после ответа службы с `--user-data-dir=<profile>` и локальным `--proxy-pac-url`,
   `--disable-quic`, `--webrtc-ip-handling-policy=disable_non_proxied_udp`,
   `--no-first-run`, `--no-default-browser-check`.
7. Отслеживать завершение по Job Object и отдельно наблюдать события окон.
   При снятии правил служба подтверждает отсутствие процессов выделенного Chromium.
8. При потере прокси/relay: браузер остаётся изолированным (fail-closed), UI показывает
   ошибку и предлагает перезапуск.

`WorkspaceSession` владеет браузером, relay, PAC и связанной изоляцией. Мастер
передаёт действующий сеанс главному окну. При отмене или сбое запуска тот же
владелец останавливает Chromium, проверяет выход, снимает правила и останавливает
локальные слушатели.
Правила снимаются только после подтверждённого выхода браузера. Job Object
отслеживает штатный сеанс. Для оставшихся после сбоя правил `RestoreStaleAsync`
использует новый снимок процессов и проверяет установочную идентичность или путь
исполняемого файла из журнала.

## 5. Параметры запуска Chromium

| Параметр | Назначение |
|---|---|
| `--user-data-dir=<path>` | изолированный профиль, сохранение cookies/истории |
| `--proxy-pac-url=http://127.0.0.1:<port>/proxy.pac` | выбор relay для разрешённых назначений |
| `--app=https://claude.ai/` | окно рабочего пространства Chromium App Mode |
| `--disable-quic` | исключить UDP/QUIC в обход прокси |
| `--webrtc-ip-handling-policy=disable_non_proxied_udp` | запрет прямого UDP для WebRTC в поддерживаемом Chromium |
| `--no-first-run`, `--no-default-browser-check` | убрать мастер первого запуска |

Запрещено добавлять: `--no-sandbox`, `--disable-web-security`,
`--ignore-certificate-errors`, `--disable-features=...SSL...`, любые «антидетект»-флаги.

Песочница и проверка TLS остаются включёнными. Пароли, сохранённые самим Chromium,
остаются в его профиле и не являются секретами Browser Guard.

## 6. Хранение данных

```
%LOCALAPPDATA%\BrowserGuard\
├── config.json          # настройки без секретов
├── secrets.dat          # DPAPI-блоб (логин/пароль прокси)
├── state\
│   └── diagnostics.json        # базовый внешний IPv4 и время проверки
├── logs\                # структурированные логи, без секретов
└── profiles\default\    # данные Chromium
```

Служба и журнал правил хранятся в `%ProgramFiles%\Claudium.Firewall`.
[Установка Claudium](WINDOWS-SETUP.md).

Рабочий профиль находится в управляемом каталоге `profiles/default`.

## 7. Зависимости

| Пакет | Зачем | Обоснование |
|---|---|---|
| `CommunityToolkit.Mvvm` | MVVM, source generators | стандарт де-факто, MIT, без магии |
| `Microsoft.Extensions.DependencyInjection` | DI | официальный, минимальный |
| `Microsoft.Extensions.Logging` | абстракция логов | официальный |
| `Serilog` + `Serilog.Sinks.File` | файловые логи с ротацией | зрелый, Apache-2.0, редакция полей |
| `System.Security.Cryptography.ProtectedData` | DPAPI | официальный, Windows-only |
| `xunit` | тесты | MIT, работает на Linux |
| `System.CommandLine` | аргументы FirewallBroker | официальный, без ручного парсинга |

Отклонено: ORM, тяжёлые UI-фреймворки, FluentAssertions v8 (платная лицензия),
библиотеки антидетекта, установщик со сторонними драйверами.

## 8. Упаковка

Единый установщик разворачивает Claudium, службу и проверенный Chromium.
Установка, обновление и удаление выполняются с UAC.
[Порядок сборки и проверки пакета](WINDOWS-SETUP.md).

## Claudium: App Mode и продуктовая оболочка (2026-11-27)

- Рабочее пространство — Chromium App Mode: план запуска добавляет `--app=https://claude.ai/`,
  поэтому нет вкладок, адресной строки, меню расширений и менеджера профилей. Проверено на
  Windows 11/Chromium 160 через UI Automation (`APP-03`, `STATUS.md`).
- Профиль постоянный, отдельный от Chrome/Edge, язык `en-US` (`--lang`, `--accept-lang`);
  системная локаль и часовой пояс не меняются.
- При повторном запуске `Browser.AutoStartWorkspace` открывает рабочее
  пространство после проверки прокси. Первый запуск без прокси открывает мастер.
- Один экземпляр приложения владеет профилем (`Global\Claudium.SingleInstance`).
- UI показывает настройки прокси. Chromium и профиль выбираются автоматически.
- Известный дефект: `target="_blank"` открывает обычное окно Chromium (ADR-10).
