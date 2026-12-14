namespace BrowserGuard.Core.Models;

/// <summary>Input for one diagnostic run. The password is passed by reference, never stored.</summary>
public sealed record DiagnosticsRequest
{
    public required ProxySettings Proxy { get; init; }

    /// <summary>A launch probe for the exact proxy and credentials in this request.</summary>
    public ProxyProbeResult? RecentProxyProbe { get; init; }

    public string? Password { get; init; }

    public string? ChromiumPath { get; init; }

    /// <summary>Run the hidden-browser WebRTC harness.</summary>
    public bool WebRtcEnabled { get; init; } = true;
}

public sealed record DnsProbeResult
{
    public required string ResolverIp { get; init; }

    public string? Provider { get; init; }
}

public sealed record WebRtcProbeResult
{
    public static WebRtcProbeResult NotRun(string error) => new() { Ran = false, Error = error };

    public bool Ran { get; init; }

    public bool LeakDetected { get; init; }

    public IReadOnlyList<string> Candidates { get; init; } = [];

    public string? Details { get; init; }

    public string? Error { get; init; }
}
