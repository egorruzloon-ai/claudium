namespace BrowserGuard.Core.Policy;

/// <summary>
/// Decides whether a top-level navigation leaves the Claudium workspace and must be
/// confirmed by the user. Official authentication hosts stay inside the app so OAuth
/// is never intercepted or broken.
/// </summary>
public static class ExternalLinkPolicy
{
    private static readonly string[] AllowedHostSuffixes =
    [
        "claude.ai",
        "anthropic.com",
        "accounts.google.com",
        "accounts.youtube.com",
        "myaccount.google.com",
        "gstatic.com",
        "googleusercontent.com",
    ];

    public static bool IsAllowedInApp(string? url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
        {
            return false;
        }

        if (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp)
        {
            return false;
        }

        var host = uri.Host.TrimEnd('.').ToLowerInvariant();
        return AllowedHostSuffixes.Any(suffix =>
            host == suffix || host.EndsWith("." + suffix, StringComparison.Ordinal));
    }

    /// <summary>Only http(s) links may be handed to the system browser.</summary>
    public static bool IsSafeExternalUrl(string? url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) &&
        (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp) &&
        !string.IsNullOrWhiteSpace(uri.Host);

    public static bool RequiresConfirmation(string? url) =>
        IsSafeExternalUrl(url) && !IsAllowedInApp(url);
}
