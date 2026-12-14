using System.Text.RegularExpressions;

namespace BrowserGuard.Core.Security;

/// <summary>
/// Removes secrets from anything that can be logged, shown or exported.
/// Used by the logger and by user-facing error messages.
/// </summary>
public static partial class SecretRedactor
{
    public const string Mask = "***";

    public static string Redact(string? text, params string?[] secrets)
    {
        if (string.IsNullOrEmpty(text))
        {
            return string.Empty;
        }

        var result = text;
        foreach (var secret in secrets)
        {
            if (!string.IsNullOrEmpty(secret))
            {
                result = result.Replace(secret, Mask, StringComparison.Ordinal);
            }
        }

        result = UserInfoPattern().Replace(result, m => $"{m.Groups[1].Value}{Mask}@{m.Groups[3].Value}");
        return KeyValuePattern().Replace(result, m => $"{m.Groups[1].Value}{Mask}");
    }

    /// <summary>Credentials inside a URL: scheme://user:password@host.</summary>
    [GeneratedRegex(
        "(?i)([a-z][a-z0-9+.-]*://[^/\\s:@]+:)([^@\\s/]+)(@)",
        RegexOptions.CultureInvariant)]
    private static partial Regex UserInfoPattern();

    /// <summary>
    /// Assignments such as password=..., "password":"...", authorization: Bearer ...
    /// Only the value is dropped.
    /// </summary>
    [GeneratedRegex(
        "(?i)([\"']?(?:password|passwd|pwd|secret|token|api[_-]?key|authorization)[\"']?\\s*[=:]\\s*(?:bearer\\s+|basic\\s+)?[\"']?)[^\\s,;&\"'}&]+",
        RegexOptions.CultureInvariant)]
    private static partial Regex KeyValuePattern();
}
