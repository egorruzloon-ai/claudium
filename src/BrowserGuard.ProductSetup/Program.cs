using System.Diagnostics;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Text.Json;
using BrowserGuard.Core.Firewall;
using Microsoft.Win32;

return ProductSetup.Run(args);

internal static partial class ProductSetup
{
    private const string Product = "Claudium";
    private const string UninstallKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Claudium";
    private static readonly string Root = FirewallStorage.DirectoryPath;
    private static readonly string App = Path.Combine(Root, "app");
    private static readonly string Browser = FirewallStorage.InstalledBrowserDirectory;
    private static readonly string Bin = Path.GetDirectoryName(FirewallStorage.BrokerPath)!;
    private static readonly string[] InstallDirectories = [App, Bin, Browser];
    private static string Shortcut => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), Product + ".lnk");

    public static int Run(string[] arguments)
    {
        Console.OutputEncoding = Encoding.UTF8;
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 19045) ||
                RuntimeInformation.ProcessArchitecture != Architecture.X64 ||
                !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            {
                throw new InvalidOperationException("Для установки требуются Windows 10 22H2 / Windows 11 x64 и права администратора.");
            }

            var ownerSid = identity.User?.Value
                ?? throw new UnauthorizedAccessException("Не удалось определить пользователя Windows.");

            switch (arguments)
            {
                case ["install", _]:
                    Install(ownerSid);
                    break;
                case ["uninstall", var executable]:
                    Uninstall(executable, ownerSid);
                    break;
                default:
                    throw new ArgumentException("Неизвестный режим установки.");
            }

            return 0;
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error.Message);
            return 1;
        }
    }

    private static void Install(string ownerSid)
    {
        ValidateLocalRoot();
        if (!Directory.Exists(Root))
        {
            new DirectoryInfo(Root).Create(ProtectedDirectoryAcl());
        }

        using var operation = OpenOperation();
        RecoverInstallation();
        var service = new FirewallServiceSetup();
        var id = Guid.NewGuid().ToString("N");
        var stage = Path.Combine(Root, id + ".stage");
        var previous = Path.Combine(Root, id + ".backup");
        var uninstaller = Path.Combine(Root, $"remove-{id}.exe");
        var link = Path.Combine(Path.GetDirectoryName(Shortcut)!, id + ".lnk");
        new DirectoryInfo(stage).Create(ProtectedDirectoryAcl());

        var journalWritten = false;
        try
        {
            var stagedApp = Path.Combine(stage, "app");
            var stagedBin = Path.Combine(stage, "bin");
            var stagedBrowser = Path.Combine(stage, "browser");
            Extract("app.zip", stagedApp, flat: false);
            Extract("broker.zip", stagedBin, flat: true);
            Extract("browser.zip", stagedBrowser, flat: false);
            foreach (var file in new[] { "chrome.exe", "chrome.dll", "icudtl.dat", "resources.pak", "locales/en-US.pak" })
            {
                FirewallStorage.RequireProtectedFile(Path.Combine(stagedBrowser, file));
            }
            ValidateChromiumVersion(stagedBrowser);
            foreach (var file in new[] { "Claudium.exe", "Claudium.dll", "coreclr.dll", "PresentationFramework.dll" })
            {
                FirewallStorage.RequireRegularFile(Path.Combine(stagedApp, file));
            }

            foreach (var file in new[] { FirewallStorage.BrokerFileName, "BrowserGuard.FirewallBroker.runtimeconfig.json", "coreclr.dll" })
            {
                FirewallStorage.RequireRegularFile(Path.Combine(stagedBin, file));
            }

            var appVersion = FileVersionInfo.GetVersionInfo(Path.Combine(stagedApp, "Claudium.exe")).ProductVersion
                ?? throw new InvalidDataException("Версия Claudium отсутствует.");
            File.Copy(Path.Combine(AppContext.BaseDirectory, "Claudium.Remove.exe"), uninstaller);
            new FileInfo(uninstaller).SetAccessControl(ProtectedFileAcl());
            CreateShortcut(link);

            new DirectoryInfo(previous).Create(ProtectedDirectoryAcl());
            var registration = ReadRegistration();
            var hadShortcut = File.Exists(Shortcut);
            if (hadShortcut)
            {
                var savedLink = Path.Combine(previous, "Claudium.lnk");
                File.Copy(Shortcut, savedLink);
                new FileInfo(savedLink).SetAccessControl(ProtectedFileAcl());
            }

            var update = new InstallTransaction(id, InstallPhase.Prepared, service.Previous,
                registration, hadShortcut, InstallDirectories.Where(Directory.Exists).Select(path => Path.GetFileName(path)!).ToArray());
            WriteInstallTransaction(update);
            journalWritten = true;

            try
            {
                File.Copy(InstallTransactionPath, Path.Combine(previous, "previous-installation.json"));
                service.Stop();
                RequireInstallationClosed();
                RestorePreviousNetwork(ownerSid);
                update = update with { Phase = InstallPhase.Replacing };
                WriteInstallTransaction(update);
                service.Disable();
                foreach (var directory in InstallDirectories)
                {
                    SaveExisting(directory, previous);
                    Directory.Move(Path.Combine(stage, Path.GetFileName(directory)), directory);
                }

                FirewallStorage.ValidateBrokerFiles();
                service.InstallAndStart(FirewallStorage.InstalledBrowserPath);
                WriteRegistration(uninstaller, appVersion);
                File.Move(link, Shortcut, overwrite: true);
                File.Delete(InstallTransactionPath);
                journalWritten = false;
            }
            catch (Exception error)
            {
                RollBack(error, RecoverInstallation);
                journalWritten = false;
                throw;
            }

            var retained = InstallDirectories.All(directory =>
                Directory.Exists(Path.Combine(previous, Path.GetFileName(directory)))) ? previous : null;
            PruneBackups(retained);
            var previousUninstaller = retained is not null &&
                registration?.GetValueOrDefault("UninstallString") is { Kind: RegistryValueKind.String, Value: var command }
                    ? command.GetString()
                    : null;
            PruneUninstallers(uninstaller, previousUninstaller);
            Console.WriteLine($"Install OK: {appVersion}");
        }
        finally
        {
            if (!journalWritten)
            {
                CleanInstallArtifacts(stage, link);
            }
        }
    }

    private static void Uninstall(string executable, string ownerSid)
    {
        ValidateLocalRoot();
        var path = Path.GetFullPath(executable);
        if (!string.Equals(Path.GetDirectoryName(path), Root, StringComparison.OrdinalIgnoreCase) ||
            !Regex.IsMatch(Path.GetFileName(path), @"\Aremove-[0-9a-f]{32}\.exe\z"))
        {
            throw new InvalidOperationException("Запустите удаление через «Установленные приложения».");
        }

        using (OpenOperation())
        {
            RecoverInstallation();
            var service = new FirewallServiceSetup();
            var registration = ReadRegistration();
            var trash = Path.Combine(Root, Guid.NewGuid().ToString("N") + ".stage");
            new DirectoryInfo(trash).Create(ProtectedDirectoryAcl());
            try
            {
                service.Stop();
                if (!FirewallRecovery.ProveExit(FirewallStorage.InstalledAppPath))
                {
                    throw new InvalidOperationException("Закройте Claudium и запустите установщик снова.");
                }

                RestorePreviousNetwork(ownerSid);
                RequireInstalledBrowserClosed();
                SaveExisting(App, trash);
                SaveExisting(Bin, trash);
                SaveExisting(Browser, trash);
                if (File.Exists(Shortcut))
                {
                    File.Move(Shortcut, Path.Combine(trash, "Claudium.lnk"));
                }

                Registry.LocalMachine.DeleteSubKeyTree(UninstallKey, throwOnMissingSubKey: false);
                service.Remove();
            }
            catch (Exception error)
            {
                RollBack(error,
                    service.RollbackConfiguration,
                    () => RestoreDirectory(Bin, trash),
                    () => RestoreDirectory(App, trash),
                    () => RestoreDirectory(Browser, trash),
                    () =>
                    {
                        var link = Path.Combine(trash, "Claudium.lnk");
                        if (File.Exists(link))
                        {
                            File.Move(link, Shortcut);
                        }
                    },
                    () => RestoreRegistration(registration),
                    service.ResumePrevious);
                throw;
            }

            Directory.Delete(trash, recursive: true);
            PruneBackups(retained: null);

            PruneUninstallers(path, previousCommand: null);
        }

        // The native uninstaller still holds its own image while this worker runs.
        if (!MoveFileEx(path, null, 4))
        {
            throw new IOException("Windows не запланировала очистку файла удаления.");
        }
    }

    private static void ValidateLocalRoot()
    {
        if (Path.GetPathRoot(Root) is not { Length: 3 })
        {
            throw new IOException("Для установки нужен локальный Program Files.");
        }

        for (var directory = new DirectoryInfo(Root); directory is not null; directory = directory.Parent)
        {
            if (directory.Exists && (directory.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new IOException("Ссылка в пути установки запрещена.");
            }
        }
    }

    private static FileStream OpenOperation()
    {
        FirewallStorage.RequireProtectedDirectory(Root);
        var operation = new FileInfo(FirewallStorage.OperationPath);
        if (!operation.Exists)
        {
            return operation.Create(FileMode.CreateNew, FileSystemRights.FullControl, FileShare.None, 4096,
                FileOptions.None, Protect(new FileSecurity(), InheritanceFlags.None, privilegedOnly: true));
        }

        return FirewallStorage.OpenOperation();
    }

    private static void RestorePreviousNetwork(string ownerSid)
    {
        using var policy = WindowsFirewallPolicy.Open();
        var journal = FirewallStorage.ReadJournal();
        FirewallRecovery.Restore(policy, journal, ownerSid);
    }

    private static void RequireInstalledBrowserClosed()
    {
        if (File.Exists(FirewallStorage.InstalledBrowserPath) &&
            !FirewallRecovery.ProveExit(FirewallPlanBuilder.Build(
                BrowserGuard.Core.Models.IsolationMode.LoopbackOnly, [FirewallStorage.InstalledBrowserPath])))
        {
            throw new InvalidOperationException("Перед изменением установки закройте выделенный Chromium Claudium.");
        }
    }

    internal static void RollBack(Exception originalError, params Action[] steps)
    {
        var errors = new List<Exception> { originalError };
        foreach (var step in steps)
        {
            try
            {
                step();
            }
            catch (Exception error)
            {
                errors.Add(error);
            }
        }

        if (errors.Count > 1)
        {
            throw new AggregateException("Откат установки завершился с ошибками.", errors);
        }
    }

    private static void PruneBackups(string? retained)
    {
        foreach (var directory in Directory.EnumerateDirectories(Root, "*.backup"))
        {
            if (directory == retained || !Regex.IsMatch(Path.GetFileName(directory), @"\A[0-9a-f]{32}\.backup\z"))
            {
                continue;
            }

            try
            {
                FirewallStorage.RequireProtectedDirectory(directory);
                Directory.Delete(directory, recursive: true);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                Console.Error.WriteLine($"Не удалось удалить предыдущую копию: {error.Message}");
            }
        }
    }

    private static void PruneUninstallers(string current, string? previousCommand)
    {
        foreach (var file in Directory.EnumerateFiles(Root, "remove-*.exe"))
        {
            if (!Regex.IsMatch(Path.GetFileName(file), @"\Aremove-[0-9a-f]{32}\.exe\z") ||
                string.Equals(file, current, StringComparison.OrdinalIgnoreCase) ||
                string.Equals($"\"{file}\"", previousCommand, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            try
            {
                FirewallStorage.RequireProtectedFile(file);
                File.Delete(file);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                Console.Error.WriteLine($"Не удалось удалить прежний файл удаления: {error.Message}");
            }
        }
    }

    private static void ValidateChromiumVersion(string directory)
    {
        using var stream = File.OpenRead(Path.Combine(AppContext.BaseDirectory, "chromium-provenance.json"));
        using var provenance = JsonDocument.Parse(stream);
        var expected = provenance.RootElement.GetProperty("Version").GetString();
        if (!Version.TryParse(expected, out var pinned) || pinned.Major < 130)
        {
            throw new InvalidDataException("Для Claudium требуется проверенный Chromium версии 130 или новее.");
        }

        foreach (var name in new[] { "chrome.exe", "chrome.dll" })
        {
            var version = FileVersionInfo.GetVersionInfo(Path.Combine(directory, name));
            var actual = new Version(version.FileMajorPart, version.FileMinorPart, version.FileBuildPart, version.FilePrivatePart);
            if (actual != pinned)
            {
                throw new InvalidDataException($"Версия {name} не совпадает с версией проверенного архива Chromium.");
            }
        }
    }

    private static void Extract(string package, string destination, bool flat)
    {
        new DirectoryInfo(destination).Create(ProtectedDirectoryAcl());
        using var archive = ZipFile.OpenRead(Path.Combine(AppContext.BaseDirectory, package));
        foreach (var entry in archive.Entries)
        {
            var segments = entry.FullName.Split('/');
            var isChromiumFirstRun = package == "browser.zip" && entry.FullName == "First Run";
            if (!isChromiumFirstRun && ((flat && segments.Length != 1) ||
                segments.Any(part => !Regex.IsMatch(part, @"\A[A-Za-z0-9][A-Za-z0-9._-]*\z"))))
            {
                throw new InvalidDataException("Недопустимый путь в пакете установки.");
            }

            var target = Path.Combine(destination, Path.Combine(segments));
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            entry.ExtractToFile(target);
            new FileInfo(target).SetAccessControl(ProtectedFileAcl());
        }
    }

    private static void SaveExisting(string source, string destination)
    {
        if (Directory.Exists(source))
        {
            FirewallStorage.RequireProtectedDirectory(source);
            Directory.Move(source, Path.Combine(destination, Path.GetFileName(source)));
        }
    }

    private static void RestoreDirectory(string path, string previous)
    {
        var copy = Path.Combine(previous, Path.GetFileName(path));
        if (Directory.Exists(copy))
        {
            Directory.Move(copy, path);
        }
    }

    private static void CreateShortcut(string path)
    {
        var shellType = Type.GetTypeFromProgID("WScript.Shell")
            ?? throw new InvalidOperationException("Windows не предоставляет создание ярлыка.");
        dynamic shell = Activator.CreateInstance(shellType)!;
        dynamic link = shell.CreateShortcut(path);
        link.TargetPath = Path.Combine(App, "Claudium.exe");
        link.WorkingDirectory = App;
        link.IconLocation = Path.Combine(App, "Claudium.exe") + ",0";
        link.Description = Product;
        link.Save();
    }

    private static Dictionary<string, RegistrationValue>? ReadRegistration()
    {
        using var key = Registry.LocalMachine.OpenSubKey(UninstallKey);
        return key?.GetValueNames().ToDictionary(name => name, name => new RegistrationValue(
            key.GetValueKind(name),
            JsonSerializer.SerializeToElement(key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames))));
    }

    private static void WriteRegistration(string uninstaller, string version)
    {
        using var key = Registry.LocalMachine.CreateSubKey(UninstallKey);
        key.SetValue("DisplayName", Product);
        key.SetValue("DisplayVersion", version);
        key.SetValue("InstallLocation", App);
        key.SetValue("DisplayIcon", Path.Combine(App, "Claudium.exe"));
        key.SetValue("UninstallString", $"\"{uninstaller}\"");
        key.SetValue("NoModify", 1);
        key.SetValue("NoRepair", 1);
    }

    private static void RestoreRegistration(Dictionary<string, RegistrationValue>? previous)
    {
        if (previous is null)
        {
            Registry.LocalMachine.DeleteSubKeyTree(UninstallKey, throwOnMissingSubKey: false);
            return;
        }

        using var key = Registry.LocalMachine.CreateSubKey(UninstallKey);
        foreach (var name in key.GetValueNames())
        {
            key.DeleteValue(name);
        }

        foreach (var (name, value) in previous)
        {
            object data = value.Kind switch
            {
                RegistryValueKind.String or RegistryValueKind.ExpandString => value.Value.GetString()!,
                RegistryValueKind.DWord => value.Value.GetInt32(),
                RegistryValueKind.QWord => value.Value.GetInt64(),
                RegistryValueKind.MultiString => value.Value.Deserialize<string[]>()!,
                RegistryValueKind.Binary or RegistryValueKind.None => value.Value.GetBytesFromBase64(),
                _ => throw new InvalidDataException("Неизвестный тип записи установщика Claudium."),
            };
            key.SetValue(name, data, value.Kind);
        }
    }

    private static DirectorySecurity ProtectedDirectoryAcl() =>
        Protect(new DirectorySecurity(), InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit);

    private static FileSecurity ProtectedFileAcl() => Protect(new FileSecurity(), InheritanceFlags.None);

    private static T Protect<T>(T acl, InheritanceFlags inheritance, bool privilegedOnly = false) where T : FileSystemSecurity
    {
        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        acl.SetOwner(administrators);
        acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var group in new[] { WellKnownSidType.BuiltinAdministratorsSid, WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinUsersSid })
        {
            if (privilegedOnly && group == WellKnownSidType.BuiltinUsersSid)
            {
                continue;
            }

            var rights = group == WellKnownSidType.BuiltinUsersSid ? FileSystemRights.ReadAndExecute : FileSystemRights.FullControl;
            acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(group, null), rights, inheritance,
                PropagationFlags.None, AccessControlType.Allow));
        }

        return acl;
    }

    [LibraryImport("kernel32.dll", EntryPoint = "MoveFileExW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool MoveFileEx(string existing, string? replacement, uint flags);
}
