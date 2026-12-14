using System.Net;
using BrowserGuard.Core.Models;

namespace BrowserGuard.Core.Chromium;

/// <summary>
/// Builds the Chromium command line. Deliberately explicit: no extra arguments,
/// no anti-detect flags, sandbox and certificate verification stay enabled.
/// </summary>
public static class ChromiumLaunchPlanBuilder
{
    /// <summary>Claudium opens the original Claude web workspace, never a rewritten copy.</summary>
    public const string DefaultStartUrl = "https://claude.ai/";

    /// <summary>Flags that must never appear in a plan (checked by tests).</summary>
    public static IReadOnlyList<string> ForbiddenFlags { get; } =
    [
        "--no-sandbox",
        "--disable-web-security",
        "--ignore-certificate-errors",
        "--ignore-certificate-errors-spki-list",
        "--allow-running-insecure-content",
        "--disable-features=IsolateOrigins",
        "--proxy-bypass-list=*",
        "--single-process",
        "--disable-site-isolation-trials",
    ];

    public static ChromiumLaunchPlan Create(
        string executablePath,
        string profileDirectory,
        RelayEndpoint relay,
        string pacUrl)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            throw new ArgumentException("Путь к Chromium не задан.", nameof(executablePath));
        }

        if (string.IsNullOrWhiteSpace(profileDirectory))
        {
            throw new ArgumentException("Путь к профилю не задан.", nameof(profileDirectory));
        }

        ArgumentNullException.ThrowIfNull(relay);
        if (relay.Host != IPAddress.Loopback.ToString() || relay.Port is < 1 or > 65535)
        {
            throw new ArgumentException("Ожидался локальный ретранслятор Claudium.", nameof(relay));
        }

        if (!Uri.TryCreate(pacUrl, UriKind.Absolute, out var pac) ||
            pac.Scheme != Uri.UriSchemeHttp || pac.Host != relay.Host || pac.UserInfo.Length != 0)
        {
            throw new ArgumentException("Ожидался локальный PAC Claudium.", nameof(pacUrl));
        }

        var arguments = new List<string>
        {
            $"--user-data-dir={profileDirectory}",
            $"--proxy-pac-url={pacUrl}",
            "--disable-quic",
            "--webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--no-first-run",
            "--no-default-browser-check",
            // The isolated profile is English (US) regardless of the Windows locale.
            // The Claudium shell keeps its own language setting.
            "--lang=en-US",
            "--accept-lang=en-US",
            $"--app={DefaultStartUrl}",
        };

        return new ChromiumLaunchPlan
        {
            ExecutablePath = executablePath,
            ProfileDirectory = profileDirectory,
            ProxyServer = relay.ToProxyServerString(),
            Arguments = arguments,
        };
    }
}
