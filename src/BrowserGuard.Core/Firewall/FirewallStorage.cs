using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace BrowserGuard.Core.Firewall;

public static class FirewallStorage
{
    public const string DirectoryName = "Claudium.Firewall";
    public const string BrokerFileName = "BrowserGuard.FirewallBroker.exe";

    public static string DirectoryPath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), DirectoryName);

    private static string BinaryDirectory => Path.Combine(DirectoryPath, "bin");

    public static string InstalledAppPath => Path.Combine(DirectoryPath, "app", "Claudium.exe");

    public static string BrokerPath => Path.Combine(BinaryDirectory, BrokerFileName);
    public static string JournalPath => Path.Combine(DirectoryPath, "firewall-journal.json");
    public static string LogPath => Path.Combine(DirectoryPath, "broker.log");
    public static string InstalledBrowserDirectory => Path.Combine(DirectoryPath, "browser");
    public static string InstalledBrowserPath => Path.Combine(InstalledBrowserDirectory, "chrome.exe");
    public static string OperationPath => Path.Combine(DirectoryPath, "firewall-operation.lock");

    [SupportedOSPlatform("windows")]
    public static bool IsInstalled()
    {
        try
        {
            ValidateInstallation();
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return false;
        }
    }

    [SupportedOSPlatform("windows")]
    public static FileStream OpenOperation()
    {
        RequireProtectedDirectory(DirectoryPath);
        var file = new FileInfo(OperationPath);
        RequireRegularFile(file.FullName);
        RequireProtectedAcl(file.GetAccessControl(), privilegedOnly: true);
        return new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.None);
    }

    [SupportedOSPlatform("windows")]
    public static void ValidateBrokerFiles()
    {
        ValidateInstallation();
        foreach (var file in Directory.EnumerateFileSystemEntries(BinaryDirectory))
        {
            RequireRegularFile(file);
            RequireProtectedAcl(new FileInfo(file).GetAccessControl());
        }
    }

    [SupportedOSPlatform("windows")]
    public static void RequireProtectedDirectory(string path)
    {
        var directory = new DirectoryInfo(path);
        if (!directory.Exists || (directory.Attributes & FileAttributes.ReparsePoint) != 0)
        {
            throw new IOException("Ожидался обычный защищённый каталог Claudium.");
        }

        RequireProtectedAcl(directory.GetAccessControl());
    }

    [SupportedOSPlatform("windows")]
    public static void RequireProtectedFile(string path)
    {
        RequireRegularFile(path);
        RequireProtectedAcl(new FileInfo(path).GetAccessControl());
    }

    public static FirewallJournal? ReadJournal()
    {
        if (!File.Exists(JournalPath))
        {
            return null;
        }

        if (OperatingSystem.IsWindows())
        {
            RequireProtectedFile(JournalPath);
        }
        else
        {
            RequireRegularFile(JournalPath);
        }

        using var input = File.OpenRead(JournalPath);
        if (input.Length > 65536)
        {
            throw new InvalidDataException("Журнал брандмауэра превышает предельный размер.");
        }

        using var reader = new StreamReader(input);
        return FirewallJournalSerializer.TryParse(reader.ReadToEnd(), out var journal)
            ? journal
            : throw new InvalidDataException("Журнал брандмауэра повреждён.");
    }

    public static void RequireRegularFile(string path)
    {
        if ((File.GetAttributes(path) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
        {
            throw new IOException("Ожидался обычный файл в каталоге брокера.");
        }
    }

    [SupportedOSPlatform("windows")]
    private static void ValidateInstallation()
    {
        if (Path.GetPathRoot(DirectoryPath) is not { Length: 3 })
        {
            throw new IOException("Каталог брокера должен находиться на локальном диске.");
        }

        for (var directory = new DirectoryInfo(BinaryDirectory); directory is not null; directory = directory.Parent)
        {
            if ((directory.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new IOException("Ссылки в пути к брокеру запрещены.");
            }
        }

        RequireRegularFile(BrokerPath);
        RequireProtectedAcl(new DirectoryInfo(DirectoryPath).GetAccessControl());
        RequireProtectedAcl(new DirectoryInfo(BinaryDirectory).GetAccessControl());
        RequireProtectedAcl(new FileInfo(BrokerPath).GetAccessControl());
    }

    [SupportedOSPlatform("windows")]
    private static void RequireProtectedAcl(FileSystemSecurity acl, bool privilegedOnly = false)
    {
        var sidType = typeof(SecurityIdentifier);
        var owner = (SecurityIdentifier?)acl.GetOwner(sidType);
        if (owner is null || !IsAdministrator(owner))
        {
            throw new UnauthorizedAccessException("Недоверенный владелец файлов брокера.");
        }

        const FileSystemRights modify = FileSystemRights.Write | FileSystemRights.Delete |
            FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions |
            FileSystemRights.TakeOwnership | (FileSystemRights)0x50000000;
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, sidType))
        {
            if (rule.AccessControlType == AccessControlType.Allow &&
                (privilegedOnly || (rule.FileSystemRights & modify) != 0) &&
                !IsAdministrator((SecurityIdentifier)rule.IdentityReference))
            {
                throw new UnauthorizedAccessException("Каталог брокера доступен для записи без повышения прав.");
            }
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool IsAdministrator(SecurityIdentifier sid) =>
        sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
        sid.IsWellKnown(WellKnownSidType.LocalSystemSid);
}
