using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using BrowserGuard.Core.Firewall;

namespace BrowserGuard.Core.Broker;

public static class FirewallServiceIdentity
{
    public const string Name = "ClaudiumFirewall";
    public const string PipeName = "Claudium.FirewallService.v1";

    public const string RegistryPath = @"SYSTEM\CurrentControlSet\Services\" + Name;

    public static string BuildImagePath(string executable, string browser) => $"\"{executable}\" --service \"{browser}\"";

    public static string? ReadBrowserPath(string? imagePath, string executable)
    {
        var prefix = $"\"{executable}\" --service \"";
        if (imagePath is null || !imagePath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) || !imagePath.EndsWith('"'))
        {
            return null;
        }

        var path = imagePath[prefix.Length..^1];
        return !path.Contains('"') && WindowsPath.IsLocalBrowserExecutable(path) ? path : null;
    }

    [SupportedOSPlatform("windows")]
    public static string? GetApprovedBrowserPath()
    {
        using var key = Registry.LocalMachine.OpenSubKey(RegistryPath);
        return ReadBrowserPath(key?.GetValue("ImagePath") as string, FirewallStorage.BrokerPath);
    }

    [SupportedOSPlatform("windows")]
    public static int GetRunningProcessId() => ReadStatus() is { CurrentState: 4 } status ? status.ProcessId : 0;

    [SupportedOSPlatform("windows")]
    public static int GetState() => ReadStatus()?.CurrentState ?? 0;

    [SupportedOSPlatform("windows")]
    private static ServiceStatusProcess? ReadStatus()
    {
        using var manager = OpenSCManager(null, null, 0x0001); // SC_MANAGER_CONNECT
        if (manager.IsInvalid)
        {
            return null;
        }

        using var service = OpenService(manager, Name, 0x0004); // SERVICE_QUERY_STATUS
        return !service.IsInvalid &&
               QueryServiceStatusEx(service, 0, out var status, Marshal.SizeOf<ServiceStatusProcess>(), out _)
            ? status
            : null;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatusProcess
    {
        public int ServiceType;
        public int CurrentState;
        public int ControlsAccepted;
        public int Win32ExitCode;
        public int ServiceSpecificExitCode;
        public int CheckPoint;
        public int WaitHint;
        public int ProcessId;
        public int ServiceFlags;
    }

    private sealed class ServiceHandle() : SafeHandleZeroOrMinusOneIsInvalid(true)
    {
        protected override bool ReleaseHandle() => CloseServiceHandle(handle);
    }

    [DllImport("advapi32.dll", EntryPoint = "OpenSCManagerW", CharSet = CharSet.Unicode)]
    private static extern ServiceHandle OpenSCManager(string? computer, string? database, int access);

    [DllImport("advapi32.dll", EntryPoint = "OpenServiceW", CharSet = CharSet.Unicode)]
    private static extern ServiceHandle OpenService(ServiceHandle manager, string name, int access);

    [DllImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatusEx(ServiceHandle service, int level, out ServiceStatusProcess status,
        int size, out int needed);

    [DllImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr handle);
}
