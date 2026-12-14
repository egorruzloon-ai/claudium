using BrowserGuard.Core.Firewall;

namespace BrowserGuard.Infrastructure;

/// <summary>Single source of truth for on-disk locations.</summary>
public static class AppPaths
{
    public const string ProductName = "BrowserGuard";

    public static string Root { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        ProductName);

    public static string ConfigFile => Path.Combine(Root, "config.json");

    public static string SecretsFile => Path.Combine(Root, "secrets.dat");

    public static string LogsDirectory => Path.Combine(Root, "logs");

    public static string StateDirectory => Path.Combine(Root, "state");

    public static string StateFile => Path.Combine(StateDirectory, "diagnostics.json");

    /// <summary>Written by the elevated helper; read by the app to detect a pending restore.</summary>
    public static string FirewallJournalFile => FirewallStorage.JournalPath;

    /// <summary>
    /// Executable and profile of the workspace the current rules belong to. Needed to answer
    /// "is the managed browser still running?" after a crash, when no process handle exists.
    /// </summary>
    public static string WorkspaceIdentityFile => Path.Combine(StateDirectory, "workspace-identity.json");

    /// <summary>Elevated helper in the machine-wide protected installation.</summary>
    public static string FirewallBrokerExecutable => FirewallStorage.BrokerPath;

    public static string ProfilesRoot => Path.Combine(Root, "profiles");

    public static string PrepareWorkspaceProfile(string? legacyProfileDirectory) =>
        PrepareWorkspaceProfile(ProfilesRoot, legacyProfileDirectory);

    internal static string PrepareWorkspaceProfile(string profilesRoot, string? legacyProfileDirectory)
    {
        var profile = Path.Combine(profilesRoot, "default");
        RequireRegularDirectoryPath(profile);
        if (!Directory.Exists(profile) && Path.IsPathFullyQualified(legacyProfileDirectory?.Trim() ?? ""))
        {
            string legacy;
            try
            {
                legacy = Path.TrimEndingDirectorySeparator(Path.GetFullPath(legacyProfileDirectory!.Trim()));
            }
            catch (ArgumentException)
            {
                return profile;
            }
            catch (NotSupportedException)
            {
                return profile;
            }
            if (!string.Equals(legacy, profile, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(Path.GetDirectoryName(legacy), profilesRoot, StringComparison.OrdinalIgnoreCase))
            {
                RequireRegularDirectoryPath(legacy);
                if (Directory.Exists(legacy))
                {
                    Directory.Move(legacy, profile);
                }
            }
        }

        return profile;
    }

    private static void RequireRegularDirectoryPath(string path)
    {
        for (var directory = new DirectoryInfo(path); directory is not null; directory = directory.Parent)
        {
            FileAttributes attributes;
            try
            {
                attributes = File.GetAttributes(directory.FullName);
            }
            catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
            {
                continue;
            }

            if ((attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != FileAttributes.Directory)
            {
                throw new IOException("Путь к профилю Claudium содержит ссылку или файл.");
            }
        }
    }

    public static void EnsureCreated()
    {
        Directory.CreateDirectory(Root);
        Directory.CreateDirectory(LogsDirectory);
        Directory.CreateDirectory(StateDirectory);
    }
}
