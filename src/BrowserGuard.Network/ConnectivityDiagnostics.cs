using System.Collections.Concurrent;
using BrowserGuard.Core.Abstractions;
using BrowserGuard.Core.Diagnostics;
using BrowserGuard.Core.Models;
using BrowserGuard.Core.Proxy;
using Microsoft.Extensions.Logging;

namespace BrowserGuard.Network;

/// <summary>
/// Runs independent checks concurrently and reports each result as it becomes available.
/// </summary>
public sealed class ConnectivityDiagnostics : IConnectivityDiagnostics
{
    private const string ProxyTcpTitle = "Доступность прокси";
    private const string ProxyAuthTitle = "Авторизация прокси";

    private readonly IProxyProbe _probe;
    private readonly IExternalIpProvider _ipv4;
    private readonly IExternalIpv6Provider _ipv6;
    private readonly IDnsProbe _dns;
    private readonly IWebRtcProbe _webRtc;
    private readonly IFirewallController _firewall;
    private readonly IDiagnosticStateStore _stateStore;
    private readonly ILogger<ConnectivityDiagnostics> _logger;

    public ConnectivityDiagnostics(
        IProxyProbe probe,
        IExternalIpProvider ipv4,
        IExternalIpv6Provider ipv6,
        IDnsProbe dns,
        IWebRtcProbe webRtc,
        IFirewallController firewall,
        IDiagnosticStateStore stateStore,
        ILogger<ConnectivityDiagnostics> logger)
    {
        _probe = probe;
        _ipv4 = ipv4;
        _ipv6 = ipv6;
        _dns = dns;
        _webRtc = webRtc;
        _firewall = firewall;
        _stateStore = stateStore;
        _logger = logger;
    }

    public async Task<DiagnosticReport> RunAsync(
        DiagnosticsRequest request,
        CancellationToken cancellationToken = default,
        IProgress<DiagnosticCheck>? progress = null)
    {
        ArgumentNullException.ThrowIfNull(request);

        var expected = DiagnosticKeys.Expected
            .Where(c => c.Key != DiagnosticKeys.WebRtc || request.WebRtcEnabled)
            .ToList();
        var checks = new ConcurrentBag<DiagnosticCheck>();

        void Add(DiagnosticCheck check)
        {
            checks.Add(check);
            progress?.Report(check);
        }

        var validation = ProxySettingsValidator.Validate(request.Proxy);
        if (!validation.IsValid)
        {
            Add(DiagnosticReportBuilder.Failure(
                DiagnosticKeys.ProxyTcp,
                ProxyTcpTitle,
                string.Join(" ", validation.Errors)));
            return DiagnosticReportBuilder.Build(checks, expected, DateTimeOffset.Now);
        }

        cancellationToken.ThrowIfCancellationRequested();
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        budget.CancelAfter(TimeSpan.FromSeconds(12));

        async Task PublishIsolationAsync()
        {
            Add(await CheckWithinBudgetAsync(
                CheckIsolationAsync, budget.Token, cancellationToken).ConfigureAwait(false)
                ?? BudgetExpired(DiagnosticKeys.Isolation));
        }

        var isolation = PublishIsolationAsync();
        var probe = request.RecentProxyProbe ??
            await CheckWithinBudgetAsync(
                async ct => await _probe.ProbeAsync(request.Proxy, request.Password, ct).ConfigureAwait(false),
                budget.Token, cancellationToken)
                .ConfigureAwait(false)
            ?? new ProxyProbeResult { Error = "Истекло общее время диагностики." };

        Add(probe.TcpReachable
            ? DiagnosticReportBuilder.Success(
                DiagnosticKeys.ProxyTcp,
                ProxyTcpTitle,
                $"{request.Proxy}: соединение установлено.",
                probe.Latency ?? TimeSpan.Zero)
            : DiagnosticReportBuilder.Failure(
                DiagnosticKeys.ProxyTcp,
                ProxyTcpTitle,
                probe.Error ?? "Прокси недоступен."));

        Add(probe.AuthenticationSucceeded switch
        {
            true => DiagnosticReportBuilder.Success(
                DiagnosticKeys.ProxyAuth,
                ProxyAuthTitle,
                "Прокси принял учётные данные и открыл туннель.",
                probe.Latency ?? TimeSpan.Zero),
            false when probe.TcpReachable => DiagnosticReportBuilder.Failure(
                DiagnosticKeys.ProxyAuth,
                ProxyAuthTitle,
                probe.Error ?? "Прокси отклонил подключение."),
            _ => DiagnosticReportBuilder.NotRun(DiagnosticKeys.ProxyAuth, ProxyAuthTitle),
        });

        string? externalIpv4 = null;
        if (probe.IsSuccess)
        {
            externalIpv4 = await RunDependentChecksAsync(request, probe, Add, budget.Token, cancellationToken)
                .ConfigureAwait(false);
        }
        else
        {
            foreach (var key in new[]
                     {
                         DiagnosticKeys.ExternalIpv4,
                         DiagnosticKeys.ExternalIpv4Change,
                         DiagnosticKeys.ExternalIpv6,
                         DiagnosticKeys.Dns,
                         DiagnosticKeys.Latency,
                         DiagnosticKeys.Https,
                         DiagnosticKeys.WebRtc,
                     })
            {
                if (key != DiagnosticKeys.WebRtc || request.WebRtcEnabled)
                {
                    Add(DiagnosticReportBuilder.NotRun(key, TitleOf(key)));
                }
            }
        }

        await isolation.ConfigureAwait(false);

        cancellationToken.ThrowIfCancellationRequested();
        var completedAt = DateTimeOffset.Now;
        var report = DiagnosticReportBuilder.Build(checks, expected, completedAt);
        await SaveBaselineAsync(externalIpv4, completedAt, cancellationToken).ConfigureAwait(false);
        return report;
    }

    private async Task<string?> RunDependentChecksAsync(
        DiagnosticsRequest request,
        ProxyProbeResult probe,
        Action<DiagnosticCheck> add,
        CancellationToken budget,
        CancellationToken cancellationToken)
    {
        async Task PublishIpv6Async()
        {
            var address = await CheckWithinBudgetAsync(
                ct => _ipv6.GetExternalIpv6Async(request.Proxy, request.Password, ct), budget, cancellationToken)
                .ConfigureAwait(false);
            add(address is null && budget.IsCancellationRequested
                ? BudgetExpired(DiagnosticKeys.ExternalIpv6)
                : CheckIpv6(address));
        }

        async Task PublishDnsAsync()
        {
            var dns = await CheckWithinBudgetAsync(
                ct => _dns.ResolveAsync(request.Proxy, request.Password, ct), budget, cancellationToken)
                .ConfigureAwait(false);
            add(dns is null
                ? DiagnosticReportBuilder.Failure(
                    DiagnosticKeys.Dns, TitleOf(DiagnosticKeys.Dns),
                    "Не удалось определить DNS-резолвер через прокси.")
                : DiagnosticReportBuilder.Success(
                    DiagnosticKeys.Dns, TitleOf(DiagnosticKeys.Dns),
                    $"Резолвер на стороне прокси: {dns.ResolverIp}.", TimeSpan.Zero));
        }

        async Task<string?> PublishIpv4AndWebRtcAsync()
        {
            var externalIpv4 = await CheckWithinBudgetAsync(
                ct => _ipv4.GetExternalIpv4Async(request.Proxy, request.Password, ct), budget, cancellationToken)
                .ConfigureAwait(false);

            add(externalIpv4 is null
                ? DiagnosticReportBuilder.Failure(
                    DiagnosticKeys.ExternalIpv4, TitleOf(DiagnosticKeys.ExternalIpv4),
                    "Не удалось получить внешний IPv4 через прокси.")
                : DiagnosticReportBuilder.Success(
                    DiagnosticKeys.ExternalIpv4, TitleOf(DiagnosticKeys.ExternalIpv4),
                    externalIpv4, TimeSpan.Zero));
            add(externalIpv4 is null
                ? DiagnosticReportBuilder.Failure(
                    DiagnosticKeys.Https, TitleOf(DiagnosticKeys.Https), "HTTPS-запрос через прокси не удался.")
                : DiagnosticReportBuilder.Success(
                    DiagnosticKeys.Https, TitleOf(DiagnosticKeys.Https),
                    "HTTPS-запрос через прокси выполнен успешно.", TimeSpan.Zero));

            var webRtc = request.WebRtcEnabled
                ? PublishWebRtcAsync(externalIpv4)
                : Task.CompletedTask;
            add(await CheckIpChangeAsync(externalIpv4).ConfigureAwait(false));
            await webRtc.ConfigureAwait(false);
            return externalIpv4;
        }

        async Task PublishWebRtcAsync(string? externalIpv4)
        {
            add(await CheckWithinBudgetAsync(
                ct => CheckWebRtcAsync(request, externalIpv4, ct), budget, cancellationToken).ConfigureAwait(false)
                ?? BudgetExpired(DiagnosticKeys.WebRtc));
        }

        add(CheckLatency(probe.Latency));
        var ipv4 = PublishIpv4AndWebRtcAsync();
        await Task.WhenAll(ipv4, PublishIpv6Async(), PublishDnsAsync()).ConfigureAwait(false);
        return await ipv4.ConfigureAwait(false);
    }

    private static async Task<T?> CheckWithinBudgetAsync<T>(
        Func<CancellationToken, Task<T?>> check, CancellationToken budget, CancellationToken caller) where T : class
    {
        try
        {
            budget.ThrowIfCancellationRequested();
            return await check(budget).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (budget.IsCancellationRequested && !caller.IsCancellationRequested)
        {
            return null;
        }
    }

    private static DiagnosticCheck BudgetExpired(string key) =>
        DiagnosticReportBuilder.NotRun(key, TitleOf(key)) with { Details = "Истекло общее время диагностики." };

    private async Task<DiagnosticCheck> CheckIpChangeAsync(string? externalIpv4)
    {
        if (externalIpv4 is null)
        {
            return DiagnosticReportBuilder.NotRun(
                DiagnosticKeys.ExternalIpv4Change,
                TitleOf(DiagnosticKeys.ExternalIpv4Change));
        }

        DiagnosticState state;
        try
        {
            state = await _stateStore.LoadAsync().ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Не удалось прочитать базовый внешний адрес.");
            state = DiagnosticState.Empty;
        }

        return IpChangeDetector.Compare(state.LastExternalIpv4, externalIpv4) switch
        {
            IpChange.Unknown => DiagnosticReportBuilder.Success(
                DiagnosticKeys.ExternalIpv4Change,
                TitleOf(DiagnosticKeys.ExternalIpv4Change),
                $"Базовый внешний адрес зафиксирован: {externalIpv4}.",
                TimeSpan.Zero),
            IpChange.Unchanged => DiagnosticReportBuilder.Success(
                DiagnosticKeys.ExternalIpv4Change,
                TitleOf(DiagnosticKeys.ExternalIpv4Change),
                $"Внешний адрес не изменился: {externalIpv4}.",
                TimeSpan.Zero),
            _ => DiagnosticReportBuilder.Failure(
                DiagnosticKeys.ExternalIpv4Change,
                TitleOf(DiagnosticKeys.ExternalIpv4Change),
                $"Внешний адрес изменился: {state.LastExternalIpv4} → {externalIpv4}. " +
                "Если провайдер меняет IP, правила изоляции по адресу прокси перестанут действовать."),
        };
    }

    private static DiagnosticCheck CheckIpv6(string? externalIpv6)
    {
        if (externalIpv6 is not null)
        {
            return DiagnosticReportBuilder.Success(
                DiagnosticKeys.ExternalIpv6,
                TitleOf(DiagnosticKeys.ExternalIpv6),
                $"IPv6 через прокси: {externalIpv6}. Прямой IPv6 не проверялся.",
                TimeSpan.Zero);
        }

        return DiagnosticReportBuilder.NotRun(DiagnosticKeys.ExternalIpv6, TitleOf(DiagnosticKeys.ExternalIpv6))
            with { Details = "Проверочные сервисы не подтвердили IPv6 через прокси. Прямой IPv6 не проверялся." };
    }

    private static DiagnosticCheck CheckLatency(TimeSpan? latency)
    {
        if (latency is null)
        {
            return DiagnosticReportBuilder.NotRun(
                DiagnosticKeys.Latency,
                TitleOf(DiagnosticKeys.Latency));
        }

        var rating = LatencyPolicy.Rate(latency.Value);
        var text = $"{latency.Value.TotalMilliseconds:0} мс ({LatencyPolicy.Describe(rating)}).";

        return rating == LatencyPolicy.Rating.Poor
            ? DiagnosticReportBuilder.Failure(
                DiagnosticKeys.Latency,
                TitleOf(DiagnosticKeys.Latency),
                $"Высокая задержка прокси: {text}",
                latency)
            : DiagnosticReportBuilder.Success(
                DiagnosticKeys.Latency,
                TitleOf(DiagnosticKeys.Latency),
                text,
                latency.Value);
    }

    private async Task<DiagnosticCheck?> CheckWebRtcAsync(
        DiagnosticsRequest request,
        string? externalIpv4,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.ChromiumPath))
        {
            return DiagnosticReportBuilder.NotRun(
                DiagnosticKeys.WebRtc,
                TitleOf(DiagnosticKeys.WebRtc)) with
            { Details = "WebRTC проверяется после запуска рабочего пространства под сетевой изоляцией." };
        }

        if (externalIpv4 is null)
        {
            return DiagnosticReportBuilder.NotRun(DiagnosticKeys.WebRtc, TitleOf(DiagnosticKeys.WebRtc)) with
            { Details = "Для проверки WebRTC нужен подтверждённый IPv4 через прокси." };
        }

        var result = await _webRtc
            .ProbeAsync(request.Proxy, request.Password, request.ChromiumPath, externalIpv4, cancellationToken)
            .ConfigureAwait(false);

        if (!result.Ran)
        {
            return new DiagnosticCheck
            {
                Key = DiagnosticKeys.WebRtc,
                Title = TitleOf(DiagnosticKeys.WebRtc),
                State = CheckState.NotRun,
                Details = result.Error ?? "WebRTC-проверка не выполнялась.",
            };
        }

        return result.LeakDetected
            ? DiagnosticReportBuilder.Failure(
                DiagnosticKeys.WebRtc,
                TitleOf(DiagnosticKeys.WebRtc),
                $"WebRTC-утечка: {result.Details}")
            : DiagnosticReportBuilder.Success(
                DiagnosticKeys.WebRtc,
                TitleOf(DiagnosticKeys.WebRtc),
                result.Details ?? "Публичных адресов вне прокси нет.",
                TimeSpan.Zero);
    }

    private async Task<DiagnosticCheck?> CheckIsolationAsync(CancellationToken cancellationToken)
    {
        var title = TitleOf(DiagnosticKeys.Isolation);
        IsolationState state;
        try
        {
            state = await _firewall.GetStateAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Не удалось получить состояние сетевой изоляции.");
            return DiagnosticReportBuilder.Failure(
                DiagnosticKeys.Isolation,
                title,
                "Не удалось определить состояние сетевой изоляции.");
        }

        if (state.Applied && state.Mode == IsolationMode.LoopbackOnly)
        {
            return DiagnosticReportBuilder.Success(
                DiagnosticKeys.Isolation,
                title,
                state.Details ?? $"Правила применены ({state.RuleCount}).",
                TimeSpan.Zero);
        }

        return DiagnosticReportBuilder.Failure(
            DiagnosticKeys.Isolation,
            title,
            state.Details ?? "Действующая изоляция не подтверждена.");
    }

    private async Task SaveBaselineAsync(
        string? externalIpv4, DateTimeOffset checkedAt, CancellationToken cancellationToken)
    {
        try
        {
            var previous = await _stateStore.LoadAsync(cancellationToken).ConfigureAwait(false);
            await _stateStore.SaveAsync(previous with
            {
                LastExternalIpv4 = externalIpv4 ?? previous.LastExternalIpv4,
                LastCheckedAt = checkedAt,
            }, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Не удалось сохранить базовый внешний адрес.");
        }
    }

    private static string TitleOf(string key) =>
        DiagnosticKeys.Expected.First(c => c.Key == key).Title;
}
