using System.IO;
using System.Windows;
using BrowserGuard.Core.Models;
using Microsoft.Win32;

namespace BrowserGuard.App.Services;

/// <summary>
/// Swaps the light/dark resource dictionary at runtime. "System" reads the Windows
/// app theme preference; failure falls back to the light theme.
/// </summary>
public sealed class ThemeService
{
    public void Apply(AppTheme theme)
    {
        var effective = theme == AppTheme.System
            ? (IsSystemLightTheme() ? AppTheme.Light : AppTheme.Dark)
            : theme;

        var fileName = effective == AppTheme.Dark ? "Dark.xaml" : "Light.xaml";
        var source = new Uri(
            $"pack://application:,,,/Claudium;component/Themes/{fileName}",
            UriKind.Absolute);

        var dictionaries = Application.Current.Resources.MergedDictionaries;
        var existing = dictionaries.FirstOrDefault(d =>
            d.Source is not null &&
            (d.Source.OriginalString.EndsWith("Light.xaml", StringComparison.OrdinalIgnoreCase) ||
             d.Source.OriginalString.EndsWith("Dark.xaml", StringComparison.OrdinalIgnoreCase)));

        var replacement = new ResourceDictionary { Source = source };
        if (existing is null)
        {
            dictionaries.Insert(0, replacement);
            return;
        }

        var index = dictionaries.IndexOf(existing);
        dictionaries[index] = replacement;
    }

    private static bool IsSystemLightTheme()
    {
        try
        {
            var value = Registry.GetValue(
                @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                "AppsUseLightTheme",
                1);
            return value is not int intValue || intValue != 0;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            return true;
        }
    }
}
