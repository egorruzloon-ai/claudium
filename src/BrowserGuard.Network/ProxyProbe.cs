using System.Diagnostics;
using System.Net.Sockets;
using BrowserGuard.Core.Abstractions;
using BrowserGuard.Core.Models;
using BrowserGuard.Network.Upstream;
using Microsoft.Extensions.Logging;

namespace BrowserGuard.Network;

/// <summary>
/// Checks that the upstream proxy is reachable, accepts our credentials and can open a tunnel.
/// A TCP connect alone is not treated as success.
/// </summary>
public sealed class ProxyProbe : IProxyProbe
{
    internal const string TestHost = "claude.ai";
    internal const int TestPort = 443;
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(8);

    private readonly ILogger<ProxyProbe> _logger;

    public ProxyProbe(ILogger<ProxyProbe> logger) => _logger = logger;

    public async Task<ProxyProbeResult> ProbeAsync(
        ProxySettings settings,
        string? password,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(Timeout);
        var stopwatch = Stopwatch.StartNew();

        try
        {
            var connector = UpstreamConnectorFactory.Create(settings, password, _logger);
            await using var tunnel = await connector
                .ConnectAsync(TestHost, TestPort, timeout.Token)
                .ConfigureAwait(false);

            stopwatch.Stop();
            return new ProxyProbeResult
            {
                TcpReachable = true,
                AuthenticationSucceeded = true,
                Latency = stopwatch.Elapsed,
            };
        }
        catch (SocketException ex)
        {
            stopwatch.Stop();
            _logger.LogInformation("Прокси недоступен: {Code}", ex.SocketErrorCode);
            return new ProxyProbeResult
            {
                TcpReachable = false,
                AuthenticationSucceeded = false,
                Latency = stopwatch.Elapsed,
                Error = "Не удалось подключиться к прокси. Проверьте адрес, порт и доступ в интернет.",
            };
        }
        catch (ProxyException ex)
        {
            stopwatch.Stop();
            _logger.LogInformation("Прокси отклонил подключение: {Reason}", ex.Message);
            return new ProxyProbeResult
            {
                TcpReachable = true,
                AuthenticationSucceeded = false,
                Latency = stopwatch.Elapsed,
                Error = ex.Message,
            };
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            stopwatch.Stop();
            return new ProxyProbeResult
            {
                TcpReachable = false,
                AuthenticationSucceeded = false,
                Latency = stopwatch.Elapsed,
                Error = "Прокси не открыл туннель к Claude за 8 секунд.",
            };
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            stopwatch.Stop();
            _logger.LogWarning(ex, "Ошибка проверки прокси.");
            return new ProxyProbeResult
            {
                TcpReachable = true,
                AuthenticationSucceeded = false,
                Latency = stopwatch.Elapsed,
                Error = "Не удалось проверить прокси. Подробности в журнале.",
            };
        }
    }
}
