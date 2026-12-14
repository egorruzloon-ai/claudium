using System.Diagnostics;
using BrowserGuard.Core.Broker;
using BrowserGuard.Core.Firewall;
using Microsoft.Win32;

internal sealed class FirewallServiceSetup
{
    internal sealed record ServiceSnapshot(string? Image, bool WasRunning, int Start, string? DisplayName);
    private bool _configurationChanged;

    public FirewallServiceSetup()
    {
        using var key = Registry.LocalMachine.OpenSubKey(FirewallServiceIdentity.RegistryPath);
        var image = key?.GetValue("ImagePath") as string;
        if (key is not null &&
            (FirewallServiceIdentity.ReadBrowserPath(image, FirewallStorage.BrokerPath) is null ||
             key.GetValue("Type") is not 16 || key.GetValue("ObjectName") is not "LocalSystem"))
        {
            throw new InvalidOperationException("Служба с этим именем имеет неизвестную конфигурацию.");
        }

        Previous = new ServiceSnapshot(image, FirewallServiceIdentity.GetRunningProcessId() != 0,
            key?.GetValue("Start") is int start ? start : 2, key?.GetValue("DisplayName") as string);
    }

    public ServiceSnapshot Previous { get; }

    public void Disable()
    {
        if (Previous.Image is not null)
        {
            RunSc("config", "start=", "disabled");
        }
    }

    public void Stop()
    {
        var state = FirewallServiceIdentity.GetState();
        if (state > 1)
        {
            if (state != 3) // SERVICE_STOP_PENDING
            {
                RunSc("stop");
            }

            WaitForState(1);
        }
    }

    public void InstallAndStart(string browser)
    {
        var image = FirewallServiceIdentity.BuildImagePath(FirewallStorage.BrokerPath, browser);
        _configurationChanged = true;
        Configure(Previous.Image is null ? "create" : "config", image);
        RunSc("start");
        WaitForState(4);
    }

    public void Remove()
    {
        if (Previous.Image is not null)
        {
            _configurationChanged = true;
            RunSc("delete");
        }
    }

    public void RollbackConfiguration()
    {
        if (!_configurationChanged)
        {
            return;
        }

        Stop();
        RestoreConfiguration(Previous);
    }

    public void RestoreConfiguration(ServiceSnapshot previous)
    {
        using var key = Registry.LocalMachine.OpenSubKey(FirewallServiceIdentity.RegistryPath);
        if (previous.Image is not null)
        {
            if (FirewallServiceIdentity.ReadBrowserPath(previous.Image, FirewallStorage.BrokerPath) is null)
            {
                throw new InvalidDataException("Журнал содержит неизвестную конфигурацию службы.");
            }

            var start = previous.Start switch
            {
                2 => "auto",
                3 => "demand",
                4 => "disabled",
                _ => throw new InvalidDataException("Неизвестный тип запуска службы Claudium."),
            };
            Configure(key is null ? "create" : "config", previous.Image, start, previous.DisplayName ?? "Claudium Firewall");
        }
        else if (key is not null)
        {
            RunSc("delete");
        }
    }

    public void ResumePrevious() => ResumePrevious(Previous);

    public void ResumePrevious(ServiceSnapshot previous)
    {
        if (previous.WasRunning && FirewallServiceIdentity.GetState() != 4)
        {
            using var key = Registry.LocalMachine.OpenSubKey(FirewallServiceIdentity.RegistryPath);
            if (!string.Equals(key?.GetValue("ImagePath") as string, previous.Image, StringComparison.Ordinal))
            {
                throw new IOException("Конфигурация прежней службы не восстановлена.");
            }

            if (FirewallServiceIdentity.GetState() == 3)
            {
                WaitForState(1);
            }

            if (FirewallServiceIdentity.GetState() == 1)
            {
                RunSc("start");
            }

            WaitForState(4);
        }
    }

    private static void Configure(string command, string image, string start = "auto", string displayName = "Claudium Firewall") =>
        RunSc(command, "binPath=", image, "type=", "own", "start=", start,
            "obj=", "LocalSystem", "DisplayName=", displayName);

    private static void WaitForState(int expected)
    {
        var deadline = Stopwatch.StartNew();
        do
        {
            if (FirewallServiceIdentity.GetState() == expected)
            {
                return;
            }

            Thread.Sleep(150);
        } while (deadline.Elapsed < TimeSpan.FromSeconds(15));

        throw new TimeoutException("Служба Claudium не перешла в требуемое состояние.");
    }

    private static void RunSc(string command, params string[] arguments)
    {
        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "sc.exe"))
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            CreateNoWindow = true,
        };
        start.ArgumentList.Add(command);
        start.ArgumentList.Add(FirewallServiceIdentity.Name);
        foreach (var argument in arguments)
        {
            start.ArgumentList.Add(argument);
        }

        using var process = Process.Start(start) ?? throw new IOException("Windows не запустила диспетчер служб.");
        var output = process.StandardOutput.ReadToEndAsync();
        if (!process.WaitForExit(15000))
        {
            process.Kill();
            throw new TimeoutException("Диспетчер служб Windows не ответил.");
        }

        if (process.ExitCode != 0)
        {
            throw new IOException($"Операция службы Windows завершилась с кодом {process.ExitCode}. {output.GetAwaiter().GetResult().Trim()}");
        }
    }
}
