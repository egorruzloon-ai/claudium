namespace BrowserGuard.Core.Models;

/// <summary>Shell language. The Chromium profile stays en-US regardless.</summary>
public enum UiLanguageCode
{
    Russian = 0,
    English = 1,
}

public enum AppTheme
{
    System = 0,
    Light = 1,
    Dark = 2,
}

public sealed record BrowserSettings
{
    /// <summary>Legacy migration hint. New sessions always use the managed default profile.</summary>
    public string? ProfileDirectory { get; init; }

    /// <summary>
    /// Open the Claude workspace automatically on the next launch, after diagnostics.
    /// First runs without a configured proxy never auto-start.
    /// </summary>
    public bool AutoStartWorkspace { get; init; } = true;

    public static BrowserSettings Empty { get; } = new();
}

public sealed record NetworkOptions
{
    /// <summary>Run the connectivity check automatically on startup.</summary>
    public bool AutoCheckOnStartup { get; init; } = true;

    /// <summary>
    /// Run the WebRTC harness. It starts a hidden Chromium with a temporary profile,
    /// so users may switch it off if they do not want an extra process.
    /// </summary>
    public bool WebRtcCheckEnabled { get; init; } = true;

    public static NetworkOptions Default { get; } = new();
}

public sealed record AppSettings
{
    public ProxySettings Proxy { get; init; } = new();

    public BrowserSettings Browser { get; init; } = BrowserSettings.Empty;

    public NetworkOptions Network { get; init; } = NetworkOptions.Default;

    /// <summary>Dark is the product default (DESIGN.md).</summary>
    public AppTheme Theme { get; init; } = AppTheme.Dark;

    /// <summary>Confirmed Claude sign-in. Network faults never reset this flag.</summary>
    public bool ClaudeSignInConfirmedByUser { get; init; }

    /// <summary>Shell language; Russian by default.</summary>
    public UiLanguageCode Language { get; init; } = UiLanguageCode.Russian;

    /// <summary>True after the three-step first-run wizard has been completed.</summary>
    public bool OnboardingCompleted { get; init; }

    public static AppSettings Default { get; } = new();
}
