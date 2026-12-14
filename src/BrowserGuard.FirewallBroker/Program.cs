using System.Security.Principal;
using BrowserGuard.Core.Firewall;

namespace BrowserGuard.Broker;

internal static class Program
{
    public static int Main(string[] args)
    {
        if (!OperatingSystem.IsWindows())
        {
            Console.Error.WriteLine("Служба брандмауэра Claudium требует Windows.");
            return 3;
        }

        if (args is not ["--service", var approvedBrowser])
        {
            Console.Error.WriteLine("Запуск службы брандмауэра выполняется диспетчером служб Windows.");
            return 2;
        }

        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
        {
            Console.Error.WriteLine("Служба брандмауэра Claudium требует прав администратора.");
            return 4;
        }

        if (!FirewallStorage.IsInstalled() ||
            !string.Equals(Environment.ProcessPath, FirewallStorage.BrokerPath, StringComparison.OrdinalIgnoreCase))
        {
            Console.Error.WriteLine("Служба должна быть установлена в защищённый каталог Claudium.");
            return 6;
        }

        return new FirewallService(approvedBrowser).Run();
    }
}

/// <summary>Minimal file log next to the journal. No secrets, no tokens.</summary>
internal sealed class BrokerLog
{
    public void Write(string message)
    {
        try
        {
            var path = FirewallStorage.LogPath;
            if (File.Exists(path))
            {
                FirewallStorage.RequireRegularFile(path);
                if (new FileInfo(path).Length >= 1024 * 1024)
                {
                    return;
                }
            }

            File.AppendAllText(path, $"{DateTimeOffset.Now:O} {message}{Environment.NewLine}");
        }
        catch (Exception)
        {
            // Diagnostics only.
        }
    }
}
