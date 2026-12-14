using System.Windows;
using BrowserGuard.Core.Models;

namespace BrowserGuard.App.Services;

internal static class ProxyPasswordConfirmation
{
    public static bool Confirm(ProxySettings proxy, string? enteredPassword)
    {
        if (!proxy.HasCredentials || string.IsNullOrEmpty(enteredPassword) || proxy.Protocol == ProxyProtocol.Https)
        {
            return true;
        }

        var owner = Application.Current.Windows.OfType<Window>().FirstOrDefault(window => window.IsActive);
        var warning = BrowserGuard.App.Localization.Localization.Instance.Format("Proxy.UnencryptedPassword", proxy.ToEndpointString());
        var answer = owner is null
            ? MessageBox.Show(warning, "Claudium", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No)
            : MessageBox.Show(owner, warning, "Claudium", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
        return answer == MessageBoxResult.Yes;
    }
}
