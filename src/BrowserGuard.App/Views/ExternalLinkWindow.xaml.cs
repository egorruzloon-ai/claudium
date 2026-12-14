using System.Windows;

namespace BrowserGuard.App.Views;

public enum ExternalLinkAction
{
    Cancel = 0,
    Copy = 1,
    OpenInBrowser = 2,
}

public partial class ExternalLinkWindow : Window
{
    private ExternalLinkAction _action = ExternalLinkAction.Cancel;

    public ExternalLinkWindow(string url)
    {
        InitializeComponent();
        UrlText.Text = url;
    }

    public static ExternalLinkAction Show(Window? owner, string url)
    {
        var window = new ExternalLinkWindow(url);
        if (owner is not null && owner.IsVisible)
        {
            window.Owner = owner;
        }
        else
        {
            window.WindowStartupLocation = WindowStartupLocation.CenterScreen;
        }

        window.ShowDialog();
        return window._action;
    }

    private void OnOpen(object sender, RoutedEventArgs e)
    {
        _action = ExternalLinkAction.OpenInBrowser;
        Close();
    }

    private void OnCopy(object sender, RoutedEventArgs e)
    {
        _action = ExternalLinkAction.Copy;
        Close();
    }

    private void OnCancel(object sender, RoutedEventArgs e)
    {
        _action = ExternalLinkAction.Cancel;
        Close();
    }
}
