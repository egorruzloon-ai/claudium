using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using BrowserGuard.Core.Broker;
using BrowserGuard.Core.Firewall;
using Microsoft.Win32.SafeHandles;

namespace BrowserGuard.Broker;

internal sealed class FirewallService(string approvedBrowser)
{
    private readonly CancellationTokenSource _stop = new();
    private readonly BrokerLog _log = new();
    private IntPtr _statusHandle;

    public int Run()
    {
        ServiceMain main = RunService;
        var table = new[]
        {
            new ServiceEntry { Name = FirewallServiceIdentity.Name, Main = main },
            new ServiceEntry(),
        };
        var connected = StartServiceCtrlDispatcher(table);
        GC.KeepAlive(main);
        _stop.Dispose();
        return connected ? 0 : 1;
    }

    private void RunService(int argumentCount, IntPtr arguments)
    {
        ServiceHandler handler = ReceiveControl;
        _statusHandle = RegisterServiceCtrlHandlerEx(FirewallServiceIdentity.Name, handler, IntPtr.Zero);
        if (_statusHandle == IntPtr.Zero)
        {
            return;
        }

        Report(ServiceState.StartPending);
        var exit = 0;
        try
        {
            var browser = WindowsPath.RequireLocalBrowserExecutable(approvedBrowser);
            if (!string.Equals(browser, FirewallStorage.InstalledBrowserPath, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("Службе требуется выделенный Chromium из пакета Claudium.");
            }

            FirewallStorage.RequireProtectedDirectory(FirewallStorage.InstalledBrowserDirectory);
            FirewallStorage.RequireProtectedFile(browser);
            FirewallStorage.ValidateBrokerFiles();
            FirewallStorage.RequireProtectedDirectory(Path.GetDirectoryName(FirewallStorage.InstalledAppPath)!);
            FirewallStorage.RequireProtectedFile(FirewallStorage.InstalledAppPath);
            using var pipe = CreatePipe();
            Report(ServiceState.Running);
            ListenAsync(pipe, browser).GetAwaiter().GetResult();
        }
        catch (OperationCanceledException) when (_stop.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            _log.Write($"service stopped: {ex.GetType().Name}: {ex.Message}");
            exit = 1064; // ERROR_EXCEPTION_IN_SERVICE
        }
        finally
        {
            Report(ServiceState.Stopped, exit);
            GC.KeepAlive(handler);
        }
    }

    private async Task ListenAsync(NamedPipeServerStream pipe, string browser)
    {
        while (!_stop.IsCancellationRequested)
        {
            await pipe.WaitForConnectionAsync(_stop.Token).ConfigureAwait(false);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
            timeout.CancelAfter(TimeSpan.FromSeconds(45));
            try
            {
                if (!IsClaudiumClient(pipe.SafePipeHandle))
                {
                    continue;
                }

                var payload = await BrokerFraming.ReadAsync(pipe, timeout.Token).ConfigureAwait(false);
                var request = payload is null ? null : BrokerJson.Deserialize<BrokerRequest>(payload);
                timeout.Token.ThrowIfCancellationRequested();

                string? owner = null;
                pipe.RunAsClient(() =>
                {
                    using var identity = WindowsIdentity.GetCurrent(ifImpersonating: true);
                    if (identity is { IsAnonymous: false })
                    {
                        owner = identity.User?.Value;
                    }
                });

                var error = BrokerRequestValidator.ValidateService(request, browser);
                var response = owner is null
                    ? BrokerResponse.Failed("Служба не смогла определить пользователя Windows.")
                    : error is not null
                        ? BrokerResponse.Failed(error)
                        : new FirewallCommandHandler(owner).Execute(request!.Command is BrokerCommand.Apply or BrokerCommand.VerifyLaunch
                            ? request with { BrowserPath = browser }
                            : request);
                await BrokerFraming.WriteResponseAsync(pipe, BrokerJson.Serialize(response), timeout.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException or UnauthorizedAccessException or InvalidDataException or JsonException)
            {
                _log.Write($"service request closed: {ex.GetType().Name}");
            }
            finally
            {
                pipe.Disconnect();
            }
        }
    }

    private static bool IsClaudiumClient(SafePipeHandle pipe)
    {
        if (!GetNamedPipeClientProcessId(pipe, out var processId) || processId == 0)
        {
            return false;
        }

        return string.Equals(WindowsPath.ReadProcessImage(processId), FirewallStorage.InstalledAppPath,
            StringComparison.OrdinalIgnoreCase);
    }

    private static NamedPipeServerStream CreatePipe()
    {
        // Interactive clients can read/write the pipe, but cannot create server instances.
        const string acl = "D:P(A;;GA;;;SY)(A;;0x0012019B;;;IU)";
        if (!ConvertStringSecurityDescriptorToSecurityDescriptor(acl, 1, out var descriptor, IntPtr.Zero))
        {
            throw new Win32Exception();
        }

        try
        {
            var security = new SecurityAttributes { Length = Marshal.SizeOf<SecurityAttributes>(), Descriptor = descriptor };
            const uint duplexOverlappedFirstInstance = 0x3 | 0x40000000 | 0x00080000;
            const uint rejectRemoteClients = 0x00000008;
            var pipe = CreateNamedPipe(@"\\.\pipe\" + FirewallServiceIdentity.PipeName,
                duplexOverlappedFirstInstance, rejectRemoteClients, 1, 8192, 8192, 0, ref security);
            if (pipe.IsInvalid)
            {
                var error = Marshal.GetLastWin32Error();
                pipe.Dispose();
                throw new Win32Exception(error);
            }

            try
            {
                return new NamedPipeServerStream(PipeDirection.InOut, isAsync: true, isConnected: false, pipe);
            }
            catch
            {
                pipe.Dispose();
                throw;
            }
        }
        finally
        {
            LocalFree(descriptor);
        }
    }

    private int ReceiveControl(int control, int eventType, IntPtr eventData, IntPtr context)
    {
        if (control is 1 or 5) // STOP or SHUTDOWN
        {
            Report(ServiceState.StopPending);
            _stop.Cancel();
        }

        return 0;
    }

    private void Report(ServiceState state, int error = 0)
    {
        var pending = state is ServiceState.StartPending or ServiceState.StopPending;
        var status = new ServiceStatus
        {
            Type = 0x10, // SERVICE_WIN32_OWN_PROCESS
            State = state,
            Controls = state == ServiceState.Running ? 0x5 : 0, // STOP and SHUTDOWN
            ExitCode = error,
            CheckPoint = pending ? 1 : 0,
            WaitHint = pending ? 10000 : 0,
        };
        if (!SetServiceStatus(_statusHandle, ref status))
        {
            _log.Write($"SetServiceStatus failed: {Marshal.GetLastWin32Error()}");
        }
    }

    private enum ServiceState { Stopped = 1, StartPending = 2, StopPending = 3, Running = 4 }

    private delegate void ServiceMain(int count, IntPtr arguments);
    private delegate int ServiceHandler(int control, int eventType, IntPtr eventData, IntPtr context);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ServiceEntry
    {
        public string? Name;
        public ServiceMain? Main;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public int Type;
        public ServiceState State;
        public int Controls;
        public int ExitCode;
        public int ServiceExitCode;
        public int CheckPoint;
        public int WaitHint;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int Length;
        public IntPtr Descriptor;
        public int Inherit;
    }

    [DllImport("advapi32.dll", EntryPoint = "StartServiceCtrlDispatcherW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool StartServiceCtrlDispatcher([In] ServiceEntry[] services);

    [DllImport("advapi32.dll", EntryPoint = "RegisterServiceCtrlHandlerExW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr RegisterServiceCtrlHandlerEx(string name, ServiceHandler handler, IntPtr context);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetServiceStatus(IntPtr handle, ref ServiceStatus status);

    [DllImport("advapi32.dll", EntryPoint = "ConvertStringSecurityDescriptorToSecurityDescriptorW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(string sddl, uint version, out IntPtr descriptor, IntPtr size);

    [DllImport("kernel32.dll", EntryPoint = "CreateNamedPipeW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafePipeHandle CreateNamedPipe(string name, uint access, uint mode, uint instances,
        uint outputBuffer, uint inputBuffer, uint timeout, ref SecurityAttributes attributes);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);

    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out int processId);
}
