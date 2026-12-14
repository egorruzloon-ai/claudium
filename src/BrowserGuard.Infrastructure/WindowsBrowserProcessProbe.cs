using System.Management;
using System.Runtime.InteropServices;
using BrowserGuard.Core.Abstractions;
using BrowserGuard.Core.Chromium;

namespace BrowserGuard.Infrastructure;

/// <summary>
/// Enumerates browser processes through CIM (<c>Win32_Process</c>), which discloses the command
/// line — the only reliable way to bind a helper process to a specific <c>--user-data-dir</c>.
/// <para>
/// One query returns everything needed. WQL does not support <c>IN (...)</c> on
/// <c>Win32_Process</c> (error 0x80041017), so a second pass is not an option; the name filter
/// keeps the result set small instead. Verified on Windows 11: a browser started by the same
/// user reports both <c>ExecutablePath</c> and <c>CommandLine</c> for every process.
/// </para>
/// <para>
/// A timeout or a failed query is reported as <see cref="BrowserProcessSnapshot.Failed"/>; an
/// empty process list is only returned when the query genuinely succeeded. A row whose command
/// line could not be read keeps a null <c>CommandLine</c>, which the caller treats as "cannot
/// prove exit".
/// </para>
/// </summary>
public sealed class WindowsBrowserProcessProbe : IBrowserProcessProbe
{
    private static readonly TimeSpan QueryTimeout = TimeSpan.FromSeconds(10);

    public BrowserProcessSnapshot Capture(IReadOnlyCollection<string> executableFileNames)
    {
        ArgumentNullException.ThrowIfNull(executableFileNames);

        if (!OperatingSystem.IsWindows())
        {
            return BrowserProcessSnapshot.Failed("Список процессов доступен только в Windows.");
        }

        var names = executableFileNames
            .Where(name => !string.IsNullOrWhiteSpace(name))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

        if (names.Length == 0)
        {
            return BrowserProcessSnapshot.Failed("Не задано имя исполняемого файла браузера.");
        }

        var filter = string.Join(" OR ", names.Select(name => $"Name = '{EscapeWql(name)}'"));

        // ProcessId before Name: WQL returns the key property first.
        var query =
            "SELECT ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine " +
            $"FROM Win32_Process WHERE {filter}";

        try
        {
            return BrowserProcessSnapshot.Complete(Execute(query).Select(ToProcessInfo).ToList());
        }
        catch (Exception ex) when (ex is ManagementException or UnauthorizedAccessException
                                       or COMException or InvalidOperationException)
        {
            return BrowserProcessSnapshot.Failed(ex.Message);
        }
    }

    private static BrowserProcessInfo ToProcessInfo(Dictionary<string, object?> row) => new()
    {
        ProcessId = (int)(uint)row["ProcessId"]!,
        ParentProcessId = row["ParentProcessId"] is uint parent ? (int)parent : 0,
        Name = row["Name"] as string,
        ExecutablePath = row["ExecutablePath"] as string,
        CommandLine = row["CommandLine"] as string,
    };

    /// <summary>
    /// Runs the query and materialises the rows. The enumeration is synchronous on purpose:
    /// with <c>ReturnImmediately = true</c> WMI can hand back a partial table, and a partial
    /// table could be mistaken for "no browser is running".
    /// </summary>
    private static List<Dictionary<string, object?>> Execute(string query)
    {
        var options = new System.Management.EnumerationOptions
        {
            Timeout = QueryTimeout,
            ReturnImmediately = false,
            Rewindable = false,
        };

        var scope = new ManagementScope(@"\\.\root\cimv2");
        scope.Connect();

        var rows = new List<Dictionary<string, object?>>();
        using var searcher = new ManagementObjectSearcher(scope, new ObjectQuery(query), options);
        using var results = searcher.Get();

        foreach (ManagementBaseObject row in results)
        {
            using (row)
            {
                var values = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
                foreach (var property in row.Properties)
                {
                    values[property.Name] = property.Value;
                }

                rows.Add(values);
            }
        }

        return rows;
    }

    private static string EscapeWql(string value) => value.Replace("'", "''", StringComparison.Ordinal);
}
