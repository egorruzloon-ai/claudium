using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace BrowserGuard.Core.Firewall;

/// <summary>
/// Windows path helpers that behave the same on Linux. The core is unit-tested on Linux with
/// Windows paths, and <see cref="Path"/> applies the host OS rules there.
/// </summary>
public static class WindowsPath
{
    /// <summary>True for "C:\dir\file.exe", "C:/dir/file.exe" and UNC "\\server\share\file.exe".</summary>
    public static bool IsAbsolute(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || path.Length < 3)
        {
            return false;
        }

        var drive = path[0];
        if (char.IsAsciiLetter(drive) && path[1] == ':' &&
            (path[2] == '\\' || path[2] == '/'))
        {
            return true;
        }

        return (path[0] == '\\' && path[1] == '\\') || (path[0] == '/' && path[1] == '/');
    }

    public static bool IsLocalBrowserExecutable(string? path)
    {
        if (path is not { Length: > 3 } || !char.IsAsciiLetter(path[0]) || path[1] != ':' ||
            path[2] is not ('\\' or '/') || path.AsSpan(3).IndexOf(':') >= 0)
        {
            return false;
        }

        var name = path[(path.LastIndexOfAny(['\\', '/']) + 1)..];
        return name.Equals("chrome.exe", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("chromium.exe", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Checks each local path component before the broker or launcher uses it.</summary>
    public static string RequireLocalBrowserExecutable(string path)
    {
        if (!IsLocalBrowserExecutable(path))
        {
            throw new IOException("Требуется локальный chrome.exe или chromium.exe.");
        }

        var fullPath = Path.GetFullPath(path);
        var componentPath = fullPath[..3];
        foreach (var component in fullPath[3..].Split(Path.DirectorySeparatorChar))
        {
            componentPath = Path.Combine(componentPath, component);
            var attributes = File.GetAttributes(componentPath);
            if ((attributes & FileAttributes.ReparsePoint) != 0 ||
                ((attributes & FileAttributes.Directory) != 0 && componentPath == fullPath))
            {
                throw new IOException("Переходы по ссылкам в пути к Chromium запрещены.");
            }
        }

        return fullPath;
    }

    [SupportedOSPlatform("windows")]
    public static string? ReadProcessImage(int processId)
    {
        const uint queryLimitedInformation = 0x1000;
        using var process = OpenProcess(queryLimitedInformation, false, processId);
        var image = new StringBuilder(1024);
        var length = image.Capacity;
        return !process.IsInvalid && QueryFullProcessImageName(process, 0, image, ref length)
            ? image.ToString()
            : null;
    }

    [DllImport("kernel32.dll")]
    private static extern SafeProcessHandle OpenProcess(
        uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, int processId);

    [DllImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageName(SafeProcessHandle process, uint flags, StringBuilder image, ref int length);

    public static string GetDirectoryName(string path)
    {
        var index = path.LastIndexOfAny(['\\', '/']);
        return index <= 0 ? string.Empty : path[..index];
    }

    public static string Combine(string directory, string fileName) =>
        string.IsNullOrEmpty(directory) ? fileName : $"{directory.TrimEnd('\\', '/')}\\{fileName}";

    /// <summary>
    /// Canonical form for comparing Windows paths: forward slashes become backslashes,
    /// the trailing separator is dropped and 8.3 short names such as <c>C:\PROGRA~1</c> are
    /// expanded. Expansion needs the file system, so it only happens for existing paths —
    /// on Linux it is skipped and the result is still consistent for two identical inputs.
    /// </summary>
    public static string Normalize(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return string.Empty;
        }

        var normalized = path.Trim().Replace('/', '\\');

        // "\\.\" prefixes the device namespace for an already absolute path.
        const string devicePrefix = @"\\.\";
        if (normalized.StartsWith(devicePrefix, StringComparison.Ordinal))
        {
            normalized = normalized[devicePrefix.Length..];
        }

        while (normalized.Length > 3 && normalized.EndsWith('\\'))
        {
            normalized = normalized[..^1];
        }

        return ExpandShortName(normalized);
    }

    private static string ExpandShortName(string path)
    {
        // Only the whole path is asked for its long form; 8.3 names only exist on Windows,
        // so other hosts keep the normalized path unchanged.
        if (!OperatingSystem.IsWindows() || path.Length == 0)
        {
            return path;
        }

        const int maxPath = 520;
        var buffer = new char[maxPath];

        try
        {
            var length = GetLongPathName(path, buffer, buffer.Length);
            if (length > 0 && length < buffer.Length)
            {
                return new string(buffer, 0, length);
            }
        }
        catch (Exception ex) when (ex is NotSupportedException or PlatformNotSupportedException
                                       or DllNotFoundException or EntryPointNotFoundException)
        {
            // The comparison stays consistent even without expansion.
        }

        return path;
    }

    [System.Runtime.InteropServices.DllImport(
        "kernel32.dll",
        EntryPoint = "GetLongPathNameW",
        CharSet = System.Runtime.InteropServices.CharSet.Unicode,
        SetLastError = true)]
    private static extern int GetLongPathName(string shortPath, [System.Runtime.InteropServices.Out] char[] longPath, int bufferLength);
}
