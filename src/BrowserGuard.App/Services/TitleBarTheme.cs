using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using BrowserGuard.Core.Models;

namespace BrowserGuard.App.Services;

/// <summary>
/// Applies the Windows 11 immersive dark title bar so a dark Claudium window does not keep
/// a bright system caption. Unsupported attributes are ignored: the window stays usable.
/// </summary>
public static class TitleBarTheme
{
    private const int DwmwaUseImmersiveDarkMode = 20;
    private const int DwmwaUseImmersiveDarkModeBefore20H1 = 19;

    public static void Apply(Window window, bool dark)
    {
        var handle = new WindowInteropHelper(window).Handle;
        if (handle == IntPtr.Zero)
        {
            return;
        }

        var value = dark ? 1 : 0;
        try
        {
            if (DwmSetWindowAttribute(handle, DwmwaUseImmersiveDarkMode, ref value, sizeof(int)) != 0)
            {
                DwmSetWindowAttribute(handle, DwmwaUseImmersiveDarkModeBefore20H1, ref value, sizeof(int));
            }
        }
        catch (DllNotFoundException)
        {
            // Older Windows builds: keep the default caption.
        }
        catch (EntryPointNotFoundException)
        {
        }
    }

    public static void Apply(Window window, AppTheme theme) =>
        Apply(window, theme == AppTheme.System ? IsSystemDark() : theme == AppTheme.Dark);

    private static bool IsSystemDark()
    {
        try
        {
            var value = Microsoft.Win32.Registry.GetValue(
                @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                "AppsUseLightTheme",
                1);
            return value is int intValue && intValue == 0;
        }
        catch (Exception)
        {
            return true;
        }
    }

    [DllImport("dwmapi.dll", PreserveSig = true)]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);
}
