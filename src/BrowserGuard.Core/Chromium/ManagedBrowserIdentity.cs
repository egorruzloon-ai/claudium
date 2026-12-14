using System.Text;
using BrowserGuard.Core.Firewall;

namespace BrowserGuard.Core.Chromium;

/// <summary>
/// Reliable identity of the managed browser: the executable plus the exact profile directory.
/// A <see cref="System.Diagnostics.Process"/> handle is not an identity — it dies when Chromium
/// hands a second launch over to an already running instance, while the browser keeps running.
/// </summary>
public sealed record ManagedBrowserIdentity
{
    public required string ExecutablePath { get; init; }

    public required string ProfileDirectory { get; init; }

    public string NormalizedExecutablePath => WindowsPath.Normalize(ExecutablePath);

    public string NormalizedProfileDirectory => WindowsPath.Normalize(ProfileDirectory);

    /// <summary>Null when the arguments cannot identify a browser (fail closed upstream).</summary>
    public static ManagedBrowserIdentity? TryCreate(string? executablePath, string? profileDirectory)
    {
        if (string.IsNullOrWhiteSpace(executablePath) || string.IsNullOrWhiteSpace(profileDirectory))
        {
            return null;
        }

        var profile = WindowsPath.Normalize(profileDirectory);
        if (profile.Length == 0)
        {
            return null;
        }

        return new ManagedBrowserIdentity
        {
            ExecutablePath = executablePath.Trim(),
            ProfileDirectory = profileDirectory.Trim(),
        };
    }

    public bool MatchesExecutable(string? path) =>
        !string.IsNullOrWhiteSpace(path) &&
        string.Equals(
            WindowsPath.Normalize(path),
            NormalizedExecutablePath,
            StringComparison.OrdinalIgnoreCase);

    /// <summary>True when the command line starts this browser with our exact profile directory.</summary>
    public bool CommandLineTargetsProfile(string? commandLine)
    {
        var declared = ExtractProfileDirectory(commandLine);
        return declared is not null &&
               string.Equals(
                   WindowsPath.Normalize(declared),
                   NormalizedProfileDirectory,
                   StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Value of <c>--user-data-dir</c>, or null when the command line does not declare one.
    /// Handles both <c>--user-data-dir=C:\a b</c> (whole switch quoted) and
    /// <c>--user-data-dir="C:\a b"</c>.
    /// </summary>
    public static string? ExtractProfileDirectory(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return null;
        }

        var arguments = SplitArguments(commandLine);
        for (var i = 0; i < arguments.Count; i++)
        {
            var argument = arguments[i];

            const string prefix = "--user-data-dir";
            if (!argument.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var rest = argument[prefix.Length..];
            if (rest.StartsWith('='))
            {
                var value = Unquote(rest[1..]);
                return value.Length == 0 ? null : value;
            }

            // "--user-data-dir" "C:\path" form.
            if (rest.Length == 0 && i + 1 < arguments.Count)
            {
                var value = Unquote(arguments[i + 1]);
                return value.Length == 0 ? null : value;
            }
        }

        return null;
    }

    /// <summary>
    /// Minimal Windows command-line splitter: double quotes group an argument, doubled quotes
    /// inside a quoted argument are literal. No environment expansion, no shell parsing.
    /// </summary>
    public static IReadOnlyList<string> SplitArguments(string commandLine)
    {
        var result = new List<string>();
        var current = new StringBuilder();
        var inQuotes = false;
        var hasToken = false;

        for (var i = 0; i < commandLine.Length; i++)
        {
            var ch = commandLine[i];

            if (ch == '"')
            {
                if (inQuotes && i + 1 < commandLine.Length && commandLine[i + 1] == '"')
                {
                    current.Append('"');
                    i++;
                    continue;
                }

                inQuotes = !inQuotes;
                hasToken = true;
                continue;
            }

            if (!inQuotes && char.IsWhiteSpace(ch))
            {
                if (hasToken || current.Length > 0)
                {
                    result.Add(current.ToString());
                    current.Clear();
                    hasToken = false;
                }

                continue;
            }

            current.Append(ch);
            hasToken = true;
        }

        if (hasToken || current.Length > 0)
        {
            result.Add(current.ToString());
        }

        return result;
    }

    private static string Unquote(string value)
    {
        var trimmed = value.Trim();
        if (trimmed.Length >= 2 && trimmed[0] == '"' && trimmed[^1] == '"')
        {
            trimmed = trimmed[1..^1];
        }

        return trimmed.Trim().TrimEnd('"');
    }
}
