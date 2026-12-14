using System.IO;
using System.Windows;
using BrowserGuard.App.Localization;
using BrowserGuard.Infrastructure;

namespace BrowserGuard.App.Views;

public partial class LogWindow : Window
{
    private const int MaxLines = 500;

    public LogWindow()
    {
        InitializeComponent();
        LoadLog();
    }

    private void OnRefresh(object sender, RoutedEventArgs e) => LoadLog();

    private void LoadLog()
    {
        try
        {
            var directory = AppPaths.LogsDirectory;
            if (!Directory.Exists(directory))
            {
                LogContent.Text = UiText.Key("Log.Missing");
                return;
            }

            var file = new DirectoryInfo(directory)
                .GetFiles("browserguard-*.log")
                .OrderByDescending(f => f.LastWriteTimeUtc)
                .FirstOrDefault();

            if (file is null)
            {
                LogContent.Text = UiText.Key("Log.Missing");
                return;
            }

            using var stream = new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            using var reader = new StreamReader(stream);
            var lines = new List<string>();
            while (reader.ReadLine() is { } line)
            {
                lines.Add(line);
                if (lines.Count > MaxLines)
                {
                    lines.RemoveAt(0);
                }
            }

            LogContent.Text = lines.Count == 0 ? UiText.Key("Log.Empty") : string.Join(Environment.NewLine, lines);
            LogContent.ScrollToEnd();
        }
        catch (IOException ex)
        {
            LogContent.Text = string.Format(UiText.Key("Log.ReadError"), ex.Message);
        }
        catch (UnauthorizedAccessException ex)
        {
            LogContent.Text = string.Format(UiText.Key("Log.AccessError"), ex.Message);
        }
    }
}
