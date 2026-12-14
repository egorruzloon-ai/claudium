namespace BrowserGuard.Core.Models;

/// <summary>
/// Exactly three states, as required by the product specification.
/// <see cref="NotRun"/> must never be rendered as success and vice versa.
/// </summary>
public enum CheckState
{
    NotRun = 0,
    Success = 1,
    Failure = 2,
}

public sealed record DiagnosticCheck
{
    public required string Key { get; init; }

    public required string Title { get; init; }

    public CheckState State { get; init; } = CheckState.NotRun;

    /// <summary>Human-readable detail; must not contain secrets.</summary>
    public string? Details { get; init; }

    public TimeSpan? Duration { get; init; }

    public DateTimeOffset? CheckedAt { get; init; }

    public bool IsTerminal => State != CheckState.NotRun;
}

public sealed record DiagnosticReport
{
    public static DiagnosticReport Empty { get; } = new() { Checks = [] };

    public IReadOnlyList<DiagnosticCheck> Checks { get; init; } = [];

    public DateTimeOffset? CompletedAt { get; init; }

    /// <summary>
    /// Any failure wins over "not run"; an incomplete run is never reported as success.
    /// </summary>
    public CheckState Overall =>
        Checks.Any(c => c.State == CheckState.Failure) ? CheckState.Failure
        : Checks.Count == 0 || Checks.Any(c => c.State == CheckState.NotRun) ? CheckState.NotRun
        : CheckState.Success;

    public DiagnosticCheck? Find(string key) =>
        Checks.FirstOrDefault(c => string.Equals(c.Key, key, StringComparison.Ordinal));
}

/// <summary>Stable diagnostic keys shared by UI, logs and tests.</summary>
public static class DiagnosticKeys
{
    public const string ProxyTcp = "proxy.tcp";
    public const string ProxyAuth = "proxy.auth";
    public const string ExternalIpv4 = "net.ipv4";
    public const string ExternalIpv4Change = "net.ipv4.change";
    public const string ExternalIpv6 = "net.ipv6";
    public const string Dns = "net.dns";
    public const string WebRtc = "net.webrtc";
    public const string Latency = "net.latency";
    public const string Https = "net.https";
    public const string Isolation = "net.isolation";

    /// <summary>Titles in display order. The report always contains every key.</summary>
    public static IReadOnlyList<(string Key, string Title)> Expected { get; } =
    [
        (ProxyTcp, "Доступность прокси"),
        (ProxyAuth, "Авторизация прокси"),
        (ExternalIpv4, "Внешний IPv4"),
        (ExternalIpv4Change, "Смена внешнего IP"),
        (ExternalIpv6, "IPv6 через прокси"),
        (Dns, "DNS-резолвер"),
        (Latency, "Задержка прокси"),
        (Https, "HTTPS через прокси"),
        (WebRtc, "WebRTC-кандидаты"),
        (Isolation, "Сетевая изоляция"),
    ];
}
