using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using BrowserGuard.Core.Abstractions;
using BrowserGuard.Core.Models;
using Microsoft.Extensions.Logging;

namespace BrowserGuard.Network;

/// <summary>
/// Determines the external address as seen through the configured proxy.
/// Free, keyless endpoints only; a failure is reported as "not verified", never as success.
/// </summary>
public sealed class ExternalIpChecker : IExternalIpProvider, IExternalIpv6Provider
{
    private static readonly string[] Ipv4Endpoints =
    [
        "https://api.ipify.org",
        "https://ifconfig.me/ip",
        "https://icanhazip.com",
    ];

    private static readonly string[] Ipv6Endpoints =
    [
        "https://api6.ipify.org",
        "https://v6.ident.me",
        "https://ipv6.icanhazip.com",
    ];

    private readonly ILogger<ExternalIpChecker> _logger;

    public ExternalIpChecker(ILogger<ExternalIpChecker> logger) => _logger = logger;

    public Task<string?> GetExternalIpv4Async(
        ProxySettings settings,
        string? password,
        CancellationToken cancellationToken = default) =>
        GetAddressAsync(settings, password, Ipv4Endpoints, AddressFamily.InterNetwork, cancellationToken);

    public Task<string?> GetExternalIpv6Async(
        ProxySettings settings,
        string? password,
        CancellationToken cancellationToken = default) =>
        GetAddressAsync(settings, password, Ipv6Endpoints, AddressFamily.InterNetworkV6, cancellationToken);

    private async Task<string?> GetAddressAsync(
        ProxySettings settings,
        string? password,
        IReadOnlyList<string> endpoints,
        AddressFamily family,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(settings);

        using var handler = ProxyHttp.CreateHandler(settings, password);
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(3) };

        foreach (var endpoint in endpoints)
        {
            try
            {
                var value = (await client.GetStringAsync(endpoint, cancellationToken).ConfigureAwait(false)).Trim();
                if (IPAddress.TryParse(value, out var address) && address.AddressFamily == family &&
                    !address.IsIPv4MappedToIPv6)
                {
                    return value;
                }

                _logger.LogDebug(
                    "Сервис {Endpoint} вернул не {Family}: {Value}",
                    endpoint,
                    family,
                    value.Length > 64 ? "<too long>" : value);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                // Caller cancelled: propagate.
                throw;
            }
            catch (Exception ex)
            {
                // Includes HttpClient timeouts (TaskCanceledException): the endpoint is
                // unavailable, not a cancelled operation. Report failure, never success.
                _logger.LogDebug(ex, "Сервис проверки IP {Endpoint} недоступен.", endpoint);
            }
        }

        return null;
    }
}
