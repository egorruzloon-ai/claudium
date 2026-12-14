using System.Net;
using System.Text.Json;
using BrowserGuard.Core.Abstractions;
using BrowserGuard.Core.Models;
using Microsoft.Extensions.Logging;

namespace BrowserGuard.Network;

/// <summary>
/// Determines which DNS resolver the proxy exit node uses. The request goes through the
/// proxy, so a resolver unknown to the local network indicates that DNS is not resolved
/// locally (no local DNS leak).
/// </summary>
public sealed class DnsResolverProbe : IDnsProbe
{
    private static readonly string[] Endpoints =
    [
        "https://edns.ip-api.com/json",
    ];

    private readonly ILogger<DnsResolverProbe> _logger;
    private readonly IReadOnlyList<string> _endpoints;

    public DnsResolverProbe(ILogger<DnsResolverProbe> logger)
    {
        _logger = logger;
        _endpoints = Endpoints;
    }

    public async Task<DnsProbeResult?> ResolveAsync(
        ProxySettings settings,
        string? password,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);

        using var client = ProxyHttp.CreateClient(settings, password);

        foreach (var endpoint in _endpoints)
        {
            try
            {
                var json = await client.GetStringAsync(endpoint, cancellationToken).ConfigureAwait(false);
                if (EdnsResponseParser.TryParse(json, out var resolverIp))
                {
                    return new DnsProbeResult { ResolverIp = resolverIp };
                }

                _logger.LogDebug("Сервис {Endpoint} вернул неожиданный ответ.", endpoint);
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
                _logger.LogDebug(ex, "Сервис DNS-диагностики {Endpoint} недоступен.", endpoint);
            }
        }

        return null;
    }
}

/// <summary>Parses the EDNS response of edns.ip-api.com. Kept pure for unit tests.</summary>
public static class EdnsResponseParser
{
    public static bool TryParse(string? json, out string resolverIp)
    {
        resolverIp = string.Empty;
        if (string.IsNullOrWhiteSpace(json))
        {
            return false;
        }

        try
        {
            using var document = JsonDocument.Parse(json);
            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            if (document.RootElement.TryGetProperty("dns", out var dns) &&
                dns.ValueKind == JsonValueKind.Object &&
                dns.TryGetProperty("ip", out var ipElement) &&
                ipElement.ValueKind == JsonValueKind.String)
            {
                var value = ipElement.GetString();
                if (IPAddress.TryParse(value, out _))
                {
                    resolverIp = value!;
                    return true;
                }
            }

            return false;
        }
        catch (JsonException)
        {
            return false;
        }
    }
}
