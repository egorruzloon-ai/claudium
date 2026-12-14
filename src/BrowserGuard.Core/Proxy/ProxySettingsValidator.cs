using System.Net;
using BrowserGuard.Core.Models;

namespace BrowserGuard.Core.Proxy;

public sealed record ProxyValidationResult
{
    public IReadOnlyList<string> Errors { get; init; } = [];


    public bool IsValid => Errors.Count == 0;
}

/// <summary>
/// Validates proxy settings before anything is launched.
/// </summary>
public static class ProxySettingsValidator
{
    public static ProxyValidationResult Validate(ProxySettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);

        var errors = new List<string>();

        var host = settings.Host?.Trim() ?? string.Empty;
        if (host.Length == 0)
        {
            errors.Add("Укажите адрес прокси-сервера.");
        }
        else if (host.Length > 253)
        {
            errors.Add("Адрес прокси-сервера слишком длинный.");
        }
        else if (!IsValidHost(host))
        {
            errors.Add("Адрес прокси должен быть IPv4-адресом или доменным именем.");
        }

        if (settings.Port is < 1 or > 65535)
        {
            errors.Add("Порт прокси должен быть в диапазоне 1–65535.");
        }

        if (!Enum.IsDefined(settings.Protocol))
        {
            errors.Add("Выбран неизвестный протокол прокси.");
        }

        if (settings.Username?.Length > 256)
        {
            errors.Add("Логин прокси слишком длинный.");
        }

        if (settings.Username is not null && settings.Username.Any(char.IsControl))
        {
            errors.Add("Логин прокси содержит недопустимые символы.");
        }

        if (host.Contains(':') && !IsValidIpv6(host))
        {
            errors.Add("IPv6-адрес указан неверно.");
        }

        return new ProxyValidationResult { Errors = errors };
    }

    private static bool IsValidHost(string host)
    {
        if (IsValidIpv6(host))
        {
            return true;
        }

        if (IPAddress.TryParse(host, out var address))
        {
            return address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork;
        }

        return Uri.CheckHostName(host) is UriHostNameType.Dns;
    }

    private static bool IsValidIpv6(string host) =>
        IPAddress.TryParse(host.Trim('[', ']'), out var address) &&
        address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6;
}
