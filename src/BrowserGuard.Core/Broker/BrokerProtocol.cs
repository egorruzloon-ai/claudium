using BrowserGuard.Core.Firewall;
using BrowserGuard.Core.Models;

namespace BrowserGuard.Core.Broker;

/// <summary>Fixed command set of the Claudium firewall service.</summary>
public enum BrokerCommand
{
    GetStatus = 1,
    Apply = 2,
    Remove = 3,
    VerifyLaunch = 4,
}

/// <summary>One request on the broker pipe. Exactly one command per connection.</summary>
public sealed record BrokerRequest
{
    public const int CurrentSchemaVersion = 1;

    public int SchemaVersion { get; init; } = CurrentSchemaVersion;

    /// <summary>Kept for protocol validation. The service rejects a nonempty value.</summary>
    public string Token { get; init; } = string.Empty;

    public BrokerCommand Command { get; init; }

    public IsolationMode Mode { get; init; } = IsolationMode.Disabled;

    public string? BrowserPath { get; init; }

    /// <summary>Kept for protocol validation. Proxy addresses are rejected by the service.</summary>
    public string? ProxyIp { get; init; }

    public int? BrowserProcessId { get; init; }
}

public sealed record BrokerResponse
{
    public bool Ok { get; init; }

    public string? Error { get; init; }

    public IsolationState State { get; init; } = IsolationState.Unknown;

    public IReadOnlyList<string> RuleNames { get; init; } = [];

    public static BrokerResponse Failed(string error) => new() { Ok = false, Error = error };
}

public static class BrokerRequestValidator
{
    public static string? ValidateService(BrokerRequest? request, string approvedBrowserPath)
    {
        if (request is null)
        {
            return "Пустой запрос.";
        }

        if (request.SchemaVersion != BrokerRequest.CurrentSchemaVersion)
        {
            return "Неподдерживаемая версия протокола.";
        }

        if (!Enum.IsDefined(request.Command))
        {
            return "Неизвестная команда.";
        }

        var needsBrowserPath = request.Command is BrokerCommand.Apply or BrokerCommand.VerifyLaunch;
        if (needsBrowserPath && (request.BrowserPath is not { Length: > 0 and <= 1024 } browserPath ||
            !WindowsPath.IsLocalBrowserExecutable(browserPath)))
        {
            return "Некорректный путь к браузеру.";
        }

        if (request.Token is not "" || request.ProxyIp is not null ||
            (request.Command == BrokerCommand.VerifyLaunch ? request.BrowserProcessId is not > 0 : request.BrowserProcessId is not null) ||
            request.Mode != (request.Command == BrokerCommand.Apply ? IsolationMode.LoopbackOnly : IsolationMode.Disabled) ||
            (needsBrowserPath
                ? !string.Equals(WindowsPath.Normalize(request.BrowserPath), WindowsPath.Normalize(approvedBrowserPath),
                    StringComparison.OrdinalIgnoreCase)
                : request.BrowserPath is not null))
        {
            return "Запрос не соответствует установленной политике службы брандмауэра.";
        }

        return null;
    }
}
