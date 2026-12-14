namespace BrowserGuard.Core.Models;

/// <summary>
/// Immutable description of a Chromium launch. Built in Core so the exact argument set
/// can be unit-tested without Windows. Protected flags are never added.
/// </summary>
public sealed record ChromiumLaunchPlan
{
    public required string ExecutablePath { get; init; }

    public required string ProfileDirectory { get; init; }

    /// <summary>Expected SOCKS5 relay used by the workspace PAC.</summary>
    public required string ProxyServer { get; init; }

    public IReadOnlyList<string> Arguments { get; init; } = [];
}

public sealed record LaunchResult
{
    public bool Started { get; init; }

    public int? ProcessId { get; init; }

    public string? Error { get; init; }

    public static LaunchResult Failed(string error) => new() { Started = false, Error = error };

    public static LaunchResult Success(int processId) => new() { Started = true, ProcessId = processId };
}

public sealed record ProcessState
{
    public static ProcessState NotRunning { get; } = new();

    public bool IsRunning { get; init; }

    public int? ProcessId { get; init; }

    public DateTimeOffset? StartedAt { get; init; }
}

/// <summary>Local relay endpoint handed to Chromium.</summary>
public sealed record RelayEndpoint
{
    public required string Host { get; init; }

    public required int Port { get; init; }

    public string ToProxyServerString() => $"socks5://{Host}:{Port}";
}

public sealed record ProxyProbeResult
{
    public bool TcpReachable { get; init; }

    public bool? AuthenticationSucceeded { get; init; }

    public TimeSpan? Latency { get; init; }

    public string? Error { get; init; }

    public bool IsSuccess => TcpReachable && AuthenticationSucceeded == true;
}
