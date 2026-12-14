using System.Text.Json;
using BrowserGuard.Core.Firewall;
using Microsoft.Win32;

internal static partial class ProductSetup
{
    private static string InstallTransactionPath => Path.Combine(Root, "update.json");

    private enum InstallPhase { Prepared, Replacing }
    private sealed record RegistrationValue(RegistryValueKind Kind, JsonElement Value);
    private sealed record InstallTransaction(
        string Id, InstallPhase Phase, FirewallServiceSetup.ServiceSnapshot Service,
        Dictionary<string, RegistrationValue>? Registration, bool HadShortcut, string[] ExistingDirectories);

    private static void WriteInstallTransaction(InstallTransaction transaction)
    {
        var temporary = InstallTransactionPath + ".tmp";
        if (File.Exists(temporary))
        {
            FirewallStorage.RequireProtectedFile(temporary);
            File.Delete(temporary);
        }

        using (var stream = new FileInfo(temporary).Create(FileMode.CreateNew,
            System.Security.AccessControl.FileSystemRights.FullControl, FileShare.None, 4096,
            FileOptions.WriteThrough, ProtectedFileAcl()))
        {
            JsonSerializer.Serialize(stream, transaction);
            stream.Flush(flushToDisk: true);
        }

        const uint replaceExisting = 1;
        const uint writeThrough = 8;
        if (!MoveFileEx(temporary, InstallTransactionPath, replaceExisting | writeThrough))
        {
            throw new System.ComponentModel.Win32Exception(System.Runtime.InteropServices.Marshal.GetLastPInvokeError());
        }
    }

    private static void RecoverInstallation()
    {
        if (!File.Exists(InstallTransactionPath))
        {
            foreach (var stageDirectory in Directory.EnumerateDirectories(Root, "*.stage"))
            {
                var oldId = Path.GetFileNameWithoutExtension(stageDirectory);
                if (Guid.TryParseExact(oldId, "N", out _) &&
                    File.Exists(Path.Combine(Root, oldId + ".backup", "installation.json")))
                {
                    throw new IOException("Обнаружено незавершённое обновление прежним установщиком. Требуется восстановление из резервной копии.");
                }
            }

            return;
        }

        FirewallStorage.RequireProtectedFile(InstallTransactionPath);
        InstallTransaction? update;
        using (var stream = File.OpenRead(InstallTransactionPath))
        {
            update = JsonSerializer.Deserialize<InstallTransaction>(stream);
        }
        if (update is null || !Guid.TryParseExact(update.Id, "N", out _) ||
            !Enum.IsDefined(update.Phase) || update.Service is null || update.ExistingDirectories is null ||
            update.ExistingDirectories.Any(name => !InstallDirectories.Any(path => Path.GetFileName(path) == name)))
        {
            throw new InvalidDataException("Журнал обновления Claudium повреждён.");
        }

        var stage = Path.Combine(Root, update.Id + ".stage");
        var backup = Path.Combine(Root, update.Id + ".backup");
        var link = Path.Combine(Path.GetDirectoryName(Shortcut)!, update.Id + ".lnk");
        FirewallStorage.RequireProtectedDirectory(stage);
        FirewallStorage.RequireProtectedDirectory(backup);

        var service = new FirewallServiceSetup();
        if (update.Phase == InstallPhase.Replacing)
        {
            RequireInstallationClosed();
            service.Stop();
            service.Disable();
            foreach (var directory in InstallDirectories)
            {
                var name = Path.GetFileName(directory);
                RestoreSwap(directory, Path.Combine(stage, name), Path.Combine(backup, name),
                    update.ExistingDirectories.Contains(name));
            }

            RestoreRegistration(update.Registration);
            if (update.HadShortcut)
            {
                var savedLink = Path.Combine(backup, "Claudium.lnk");
                FirewallStorage.RequireProtectedFile(savedLink);
                File.Copy(savedLink, link, overwrite: true);
                File.Move(link, Shortcut, overwrite: true);
            }
            else
            {
                File.Delete(Shortcut);
            }

            service.RestoreConfiguration(update.Service);
        }

        service.ResumePrevious(update.Service);
        File.Delete(InstallTransactionPath);
        CleanInstallArtifacts(stage, link);
    }

    private static void RequireInstallationClosed()
    {
        if (!FirewallRecovery.ProveExit(FirewallStorage.InstalledAppPath))
        {
            throw new InvalidOperationException("Закройте Claudium и запустите установщик снова.");
        }

        RequireInstalledBrowserClosed();
    }

    internal static void RestoreSwap(string current, string stage, string backup, bool hadOriginal)
    {
        if (Directory.Exists(backup))
        {
            if (!hadOriginal)
            {
                throw new IOException($"Неожиданная резервная копия каталога: {backup}");
            }

            if (Directory.Exists(current))
            {
                Directory.Move(current, stage);
            }

            Directory.Move(backup, current);
        }
        else if (!hadOriginal && Directory.Exists(current))
        {
            Directory.Move(current, stage);
        }
        else if (hadOriginal && (!Directory.Exists(current) || !Directory.Exists(stage)))
        {
            throw new IOException($"Не найдена прежняя папка установки: {current}");
        }
    }

    private static void CleanInstallArtifacts(string stage, string link)
    {
        try
        {
            File.Delete(link);
            if (Directory.Exists(stage))
            {
                Directory.Delete(stage, recursive: true);
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"Не удалось очистить временные файлы установки: {error.Message}");
        }
    }
}
