using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace BrowserGuard.Network;

/// <summary>Only processes launched into this job can use its relay.</summary>
[SupportedOSPlatform("windows")]
internal sealed class WindowsRelayJob : IDisposable
{
    private readonly SafeFileHandle _job;
    private readonly SafeFileHandle _completion;
    private TaskCompletionSource _jobChanged = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private bool _terminating;

    public WindowsRelayJob()
    {
        _job = OpenJob();
        _completion = CreateIoCompletionPort(new IntPtr(-1), IntPtr.Zero, UIntPtr.Zero, 1);
        var association = new CompletionAssociation
        {
            Key = new IntPtr(1),
            Port = _completion.DangerousGetHandle(),
        };
        if (_completion.IsInvalid ||
            !SetInformationJobObject(_job, 7, ref association, Marshal.SizeOf<CompletionAssociation>()))
        {
            var error = Marshal.GetLastPInvokeError();
            _completion.Dispose();
            _job.Dispose();
            throw new Win32Exception(error);
        }

        _ = Task.Factory.StartNew(WatchJob, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
    }

    private void WatchJob()
    {
        using (_completion)
        {
            while (!_job.IsClosed)
            {
                if (!GetQueuedCompletionStatus(_completion, out var message, out _, out _, 1000))
                {
                    const int waitTimeout = 258;
                    if (Marshal.GetLastPInvokeError() != waitTimeout)
                    {
                        return;
                    }

                    continue;
                }

                const uint activeProcessZero = 4;
                if (message == activeProcessZero)
                {
                    Interlocked.Exchange(ref _jobChanged,
                        new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously)).TrySetResult();
                }
            }
        }
    }

    public bool HasActiveProcesses()
    {
        if (!QueryInformationJobObject(_job, 1, out var accounting, Marshal.SizeOf<JobAccounting>(), IntPtr.Zero))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        }

        return accounting.ActiveProcesses != 0;
    }

    public async Task WaitForEmptyAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var changed = Volatile.Read(ref _jobChanged).Task;
            if (!HasActiveProcesses())
            {
                return;
            }

            try
            {
                await changed.WaitAsync(TimeSpan.FromSeconds(1), cancellationToken).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                // Job notifications can be missed. Recheck the kernel's active process count.
            }
        }
    }

    public void Terminate()
    {
        _terminating = true;
        if (HasActiveProcesses() && !TerminateJobObject(_job, 1))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        }
    }

    public async Task<Process> StartAsync(
        ProcessStartInfo start, Func<int, CancellationToken, Task> confirmIsolation, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(confirmIsolation);
        cancellationToken.ThrowIfCancellationRequested();
        if (_terminating)
        {
            throw new InvalidOperationException("Сеанс Chromium завершает работу.");
        }

        if (start.UseShellExecute || start.RedirectStandardInput || start.RedirectStandardOutput ||
            start.RedirectStandardError || start.Arguments.Length != 0)
        {
            throw new ArgumentException("Для изолированного Chromium требуется прямой запуск с ArgumentList.", nameof(start));
        }

        var commandLine = new StringBuilder(Quote(start.FileName));
        foreach (var argument in start.ArgumentList)
        {
            commandLine.Append(' ').Append(Quote(argument));
        }

        var startup = new StartupInfo { Size = Marshal.SizeOf<StartupInfo>() };
        const uint createSuspended = 0x00000004;
        const uint createNoWindow = 0x08000000;
        var flags = createSuspended | (start.CreateNoWindow ? createNoWindow : 0u);
        if (!CreateProcessW(start.FileName, commandLine, IntPtr.Zero, IntPtr.Zero, false,
                flags, IntPtr.Zero, start.WorkingDirectory.Length == 0 ? null : start.WorkingDirectory,
                ref startup, out var launched))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        }

        using var processHandle = new SafeProcessHandle(launched.Process, ownsHandle: true);
        using var threadHandle = new SafeFileHandle(launched.Thread, ownsHandle: true);
        Process? process = null;
        try
        {
            // Assignment before the first instruction also covers Chromium's network subprocess.
            if (!AssignProcessToJobObject(_job, processHandle))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError());
            }

            process = Process.GetProcessById(launched.ProcessId);
            // The suspended process is already visible to the broker's exit check.
            // Any removal before its creation is detected by the serialized rule check.
            await confirmIsolation(launched.ProcessId, cancellationToken).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            if (ResumeThread(threadHandle) != 1)
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError());
            }

            return process;
        }
        catch (Exception launchError)
        {
            try
            {
                var terminated = TerminateProcess(processHandle, 1);
                var terminateError = Marshal.GetLastPInvokeError();
                const uint waitObject = 0;
                var wait = await Task.Run(() => WaitForSingleObject(processHandle, 5000)).ConfigureAwait(false);
                if (wait != waitObject)
                {
                    Exception cleanupError = terminated
                        ? new TimeoutException("Прерванный процесс Chromium не завершился за отведённое время.")
                        : new Win32Exception(terminateError);
                    throw new AggregateException(launchError, cleanupError);
                }
            }
            finally
            {
                process?.Dispose();
            }

            throw;
        }
    }

    public static (int ProcessId, string Reason) FindConnectionOwner(IPEndPoint server, IPEndPoint client)
    {
        const int addressFamilyIPv4 = 2;
        const int tcpTableOwnerPidConnections = 4;
        const uint errorInsufficientBuffer = 122;
        const uint maxTableSize = 16 * 1024 * 1024;
        if (server.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork ||
            client.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
        {
            return (0, "address_family");
        }

        uint size = 0;
        var result = GetExtendedTcpTable(IntPtr.Zero, ref size, false, addressFamilyIPv4, tcpTableOwnerPidConnections, 0);
        const int maxAttempts = 3;
        for (var attempt = 0; result == errorInsufficientBuffer && attempt < maxAttempts; attempt++)
        {
            if (size is < 4 or > maxTableSize)
            {
                return (0, "table_size");
            }

            var capacity = size;
            var table = Marshal.AllocHGlobal((int)capacity);
            try
            {
                result = GetExtendedTcpTable(table, ref size, false, addressFamilyIPv4, tcpTableOwnerPidConnections, 0);
                if (result == 0)
                {
                    return ReadConnectionOwner(table, capacity, server, client);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(table);
            }
        }

        return (0, result == errorInsufficientBuffer ? "table_grew" : "table_read");
    }

    private static (int ProcessId, string Reason) ReadConnectionOwner(
        IntPtr table, uint capacity, IPEndPoint server, IPEndPoint client)
    {
        const int rowSize = 24;
        var count = Marshal.ReadInt32(table);
        if (count < 0 || count > (capacity - 4) / rowSize)
        {
            return (0, "table_size");
        }

        var clientAddress = BitConverter.ToInt32(client.Address.GetAddressBytes());
        var serverAddress = BitConverter.ToInt32(server.Address.GetAddressBytes());
        var clientPort = (ushort)IPAddress.HostToNetworkOrder((short)client.Port);
        var serverPort = (ushort)IPAddress.HostToNetworkOrder((short)server.Port);
        for (var index = 0; index < count; index++)
        {
            var row = table + 4 + index * rowSize;
            if (Marshal.ReadInt32(row) == 5 && Marshal.ReadInt32(row, 4) == clientAddress &&
                (ushort)Marshal.ReadInt32(row, 8) == clientPort && Marshal.ReadInt32(row, 12) == serverAddress &&
                (ushort)Marshal.ReadInt32(row, 16) == serverPort)
            {
                var pid = Marshal.ReadInt32(row, 20);
                return pid > 0 ? (pid, "matched") : (0, "unknown_pid");
            }
        }

        return (0, "no_connection");
    }

    public bool OwnsProcess(int processId)
    {
        const uint processQueryLimitedInformation = 0x1000;
        using var owner = OpenProcess(processQueryLimitedInformation, false, processId);
        return !owner.IsInvalid && IsProcessInJob(owner, _job, out var belongs) && belongs;
    }

    public void Dispose() => _job.Dispose();

    private static SafeFileHandle OpenJob()
    {
        var job = CreateJobObjectW(IntPtr.Zero, null);
        if (job.IsInvalid)
        {
            var error = Marshal.GetLastPInvokeError();
            job.Dispose();
            throw new Win32Exception(error);
        }

        return job;
    }

    private static string Quote(string argument)
    {
        var quoted = new StringBuilder().Append('"');
        var slashes = 0;
        foreach (var c in argument)
        {
            if (c == '\\')
            {
                slashes++;
                continue;
            }

            quoted.Append('\\', c == '"' ? slashes * 2 + 1 : slashes).Append(c);
            slashes = 0;
        }

        return quoted.Append('\\', slashes * 2).Append('"').ToString();
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CompletionAssociation
    {
        public IntPtr Key;
        public IntPtr Port;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JobAccounting
    {
        public long TotalUserTime, TotalKernelTime, ThisPeriodTotalUserTime, ThisPeriodTotalKernelTime;
        public uint TotalPageFaultCount, TotalProcesses, ActiveProcesses, TotalTerminatedProcesses;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfo
    {
        public int Size;
        public IntPtr Reserved, Desktop, Title;
        public int X, Y, XSize, YSize, XCountChars, YCountChars, FillAttribute, Flags;
        public short ShowWindow, ReservedSize;
        public IntPtr ReservedBytes, StandardInput, StandardOutput, StandardError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public IntPtr Process, Thread;
        public int ProcessId, ThreadId;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeFileHandle CreateJobObjectW(IntPtr attributes, string? name);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateProcessW(string application, StringBuilder commandLine, IntPtr processAttributes,
        IntPtr threadAttributes, [MarshalAs(UnmanagedType.Bool)] bool inheritHandles, uint flags, IntPtr environment,
        string? directory, ref StartupInfo startup, out ProcessInformation process);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AssignProcessToJobObject(SafeFileHandle job, SafeProcessHandle process);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint ResumeThread(SafeFileHandle thread);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool TerminateProcess(SafeProcessHandle process, uint exitCode);

    [DllImport("kernel32.dll")]
    private static extern uint WaitForSingleObject(SafeProcessHandle handle, uint milliseconds);

    [DllImport("kernel32.dll")]
    private static extern SafeProcessHandle OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, int processId);

    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsProcessInJob(SafeProcessHandle process, SafeFileHandle job,
        [MarshalAs(UnmanagedType.Bool)] out bool belongs);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeFileHandle CreateIoCompletionPort(IntPtr file, IntPtr port, UIntPtr key, uint concurrency);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetInformationJobObject(SafeFileHandle job, int informationClass,
        ref CompletionAssociation information, int size);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryInformationJobObject(SafeFileHandle job, int informationClass,
        out JobAccounting information, int size, IntPtr returnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool TerminateJobObject(SafeFileHandle job, uint exitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetQueuedCompletionStatus(SafeFileHandle port, out uint message,
        out nuint key, out IntPtr overlapped, uint milliseconds);

    [DllImport("iphlpapi.dll")]
    private static extern uint GetExtendedTcpTable(IntPtr table, ref uint size, [MarshalAs(UnmanagedType.Bool)] bool sort,
        int addressFamily, int tableClass, uint reserved);
}
