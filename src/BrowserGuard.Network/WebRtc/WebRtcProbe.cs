using System.Diagnostics;
using System.Text.Json;
using BrowserGuard.Core.Abstractions;
using BrowserGuard.Core.Firewall;
using BrowserGuard.Core.Diagnostics;
using BrowserGuard.Core.Models;
using Microsoft.Extensions.Logging;

namespace BrowserGuard.Network.WebRtc;

/// <summary>
/// Starts a hidden Chromium with the production proxy and WebRTC policy, collects ICE
/// candidates from a local page and checks whether any public address bypassed the proxy.
/// </summary>
public sealed class WebRtcProbe : IWebRtcProbe
{
    private static readonly TimeSpan ReportTimeout = TimeSpan.FromSeconds(18);

    private readonly IProxyRelay _relay;
    private readonly ILogger<WebRtcProbe> _logger;

    private readonly IFirewallController? _firewall;

    public WebRtcProbe(IProxyRelay relay, ILogger<WebRtcProbe> logger, IFirewallController? firewall = null)
    {
        _relay = relay;
        _logger = logger;
        _firewall = firewall;
    }

    public async Task<WebRtcProbeResult> ProbeAsync(
        ProxySettings settings,
        string? password,
        string chromiumPath,
        string? proxyExitIpv4,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);

        if (string.IsNullOrWhiteSpace(chromiumPath) || !File.Exists(chromiumPath))
        {
            return WebRtcProbeResult.NotRun("Chromium не найден: WebRTC-проверка не выполнялась.");
        }

        var relayStarted = false;
        try
        {
            var browser = _relay as IRelayBrowserLauncher;
            var endpoint = _relay.Endpoint;
            if (OperatingSystem.IsWindows())
            {
                if (browser is null || endpoint is null || _firewall is null)
                {
                    return WebRtcProbeResult.NotRun(
                        "WebRTC проверяется после запуска рабочего пространства под сетевой изоляцией.");
                }
            }
            else
            {
                if (endpoint is not null)
                {
                    return WebRtcProbeResult.NotRun("Локальный ретранслятор уже используется.");
                }

                endpoint = await _relay.StartAsync(settings, password, cancellationToken).ConfigureAwait(false);
                relayStarted = true;
            }

            var proxyServer = endpoint.ToProxyServerString();

            await using var server = WebRtcHarnessServer.Start(
                OperatingSystem.IsWindows() ? browser!.OwnsBrowserConnection : null);
            var profile = Path.Combine(
                Path.GetTempPath(),
                "BrowserGuard-ice-" + Guid.NewGuid().ToString("N"));

            Directory.CreateDirectory(profile);
            try
            {
                using var process = await StartBrowserAsync(chromiumPath, profile, proxyServer, server.PageUri, cancellationToken)
                    .ConfigureAwait(false);
                if (process is null)
                {
                    return WebRtcProbeResult.NotRun("Не удалось запустить скрытый Chromium для WebRTC-проверки.");
                }

                string? body;
                try
                {
                    body = await WaitForResultAsync(process, server, cancellationToken).ConfigureAwait(false);
                }
                finally
                {
                    StopBrowser(process);
                }

                if (string.IsNullOrWhiteSpace(body))
                {
                    return WebRtcProbeResult.NotRun(
                        "Скрытый Chromium не передал ICE-кандидаты за отведённое время.");
                }

                return Interpret(body, proxyExitIpv4);
            }
            finally
            {
                TryDeleteDirectory(profile);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "WebRTC-проверка не выполнена.");
            return WebRtcProbeResult.NotRun("WebRTC-проверку не удалось выполнить. Подробности в журнале.");
        }
        finally
        {
            if (relayStarted)
            {
                await _relay.StopAsync(CancellationToken.None).ConfigureAwait(false);
            }
        }
    }

    private WebRtcProbeResult Interpret(string body, string? proxyExitIpv4)
    {
        try
        {
            using var document = JsonDocument.Parse(body);
            var root = document.RootElement;

            if (root.ValueKind != JsonValueKind.Object ||
                !root.TryGetProperty("status", out var status) || status.ValueKind != JsonValueKind.String ||
                !root.TryGetProperty("candidates", out var array) || array.ValueKind != JsonValueKind.Array)
            {
                return WebRtcProbeResult.NotRun("Скрытый Chromium вернул некорректный результат.");
            }

            switch (status.GetString())
            {
                case "timeout":
                    return WebRtcProbeResult.NotRun("Chromium не завершил сбор ICE-кандидатов за отведённое время.");
                case "error":
                    return WebRtcProbeResult.NotRun("Скрытый Chromium не смог собрать ICE-кандидаты.");
                case "complete":
                    break;
                default:
                    return WebRtcProbeResult.NotRun("Скрытый Chromium вернул некорректный результат.");
            }

            var candidates = new List<string>();
            foreach (var item in array.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(item.GetString()))
                {
                    return WebRtcProbeResult.NotRun("Скрытый Chromium вернул некорректный результат.");
                }

                candidates.Add(item.GetString()!);
            }

            if (candidates.Count == 0)
            {
                return new WebRtcProbeResult
                {
                    Ran = true,
                    LeakDetected = false,
                    Candidates = [],
                    Details = "Сбор завершён: в этом прогоне ICE-кандидаты не наблюдались.",
                };
            }

            var assessment = WebRtcCandidateAnalyzer.Analyze(candidates, proxyExitIpv4);
            if (assessment.CandidateCount != candidates.Count)
            {
                return WebRtcProbeResult.NotRun("Скрытый Chromium вернул некорректные ICE-кандидаты.");
            }

            var details = assessment.LeakedAddresses.Count > 0
                ? $"Публичные адреса вне прокси: {string.Join(", ", assessment.LeakedAddresses)}."
                : $"Кандидатов: {assessment.CandidateCount}, публичных адресов вне прокси нет.";

            if (assessment.LeakedAddresses.Count > 0)
            {
                _logger.LogWarning(
                    "WebRTC: обнаружены публичные адреса вне прокси ({Count}).",
                    assessment.LeakedAddresses.Count);
            }

            return new WebRtcProbeResult
            {
                Ran = true,
                LeakDetected = assessment.LeakedAddresses.Count > 0,
                Candidates = candidates,
                Details = details,
            };
        }
        catch (JsonException ex)
        {
            _logger.LogDebug(ex, "Некорректный ответ WebRTC harness.");
            return WebRtcProbeResult.NotRun("Скрытый Chromium вернул некорректный результат.");
        }
    }

    private static async Task<string?> WaitForResultAsync(
        Process process,
        WebRtcHarnessServer server,
        CancellationToken cancellationToken)
    {
        var reportTask = server.WaitForReportAsync(ReportTimeout, cancellationToken);
        var exitTask = process.WaitForExitAsync(cancellationToken);
        var first = await Task.WhenAny(reportTask, exitTask).ConfigureAwait(false);

        if (first == reportTask)
        {
            return await reportTask.ConfigureAwait(false);
        }

        // Give the page a moment to deliver a report that raced with browser shutdown.
        try
        {
            return await reportTask.WaitAsync(TimeSpan.FromSeconds(2), cancellationToken).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            return null;
        }
    }

    private async Task<Process?> StartBrowserAsync(
        string chromiumPath, string profile, string proxyServer, Uri pageUri, CancellationToken cancellationToken)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = chromiumPath,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = !OperatingSystem.IsWindows(),
            RedirectStandardError = !OperatingSystem.IsWindows(),
        };

        foreach (var argument in new[]
                 {
                     "--headless=new",
                     "--disable-gpu",
                     "--no-first-run",
                     "--no-default-browser-check",
                     "--disable-quic",
                     "--webrtc-ip-handling-policy=disable_non_proxied_udp",
                     "--proxy-bypass-list=127.0.0.1;localhost",
                     $"--user-data-dir={profile}",
                     $"--proxy-server={proxyServer}",
                     pageUri.ToString(),
                 })
        {
            startInfo.ArgumentList.Add(argument);
        }

        if (OperatingSystem.IsWindows())
        {
            if (_relay is not IRelayBrowserLauncher launcher || _firewall is null ||
                _relay.Endpoint?.ToProxyServerString() != proxyServer)
            {
                return null;
            }

            startInfo.FileName = WindowsPath.RequireLocalBrowserExecutable(chromiumPath);
            return await launcher.StartRelayedBrowserAsync(startInfo,
                (pid, token) => _firewall.ConfirmLaunchAsync(startInfo.FileName, pid, token), cancellationToken).ConfigureAwait(false);
        }

        var process = Process.Start(startInfo);
        if (process is null)
        {
            return null;
        }

        // Drain the pipes: an unread redirected stream can block Chromium.
        process.OutputDataReceived += (_, _) => { };
        process.ErrorDataReceived += (_, e) =>
        {
            if (!string.IsNullOrWhiteSpace(e.Data))
            {
                _logger.LogDebug("WebRTC Chromium: {Line}", Shorten(e.Data));
            }
        };
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();
        return process;
    }

    private static void StopBrowser(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
                process.WaitForExit(5000);
            }
        }
        catch (Exception)
        {
            // The browser may have exited on its own.
        }
    }

    private static void TryDeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }
        }
        catch (Exception)
        {
            // A locked Chromium cache directory is not a diagnostic failure.
        }
    }

    private static string Shorten(string value) =>
        value.Length <= 160 ? value : value[..160] + "…";
}
