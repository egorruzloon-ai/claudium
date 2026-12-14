using BrowserGuard.Core.Broker;
using BrowserGuard.Core.Firewall;

namespace BrowserGuard.Infrastructure;

/// <summary>Resolves the browser installed for the Claudium firewall service.</summary>
public static class ChromiumLocator
{
    public static string? FindWorkspaceExecutable()
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        var path = FirewallServiceIdentity.GetApprovedBrowserPath();
        return string.Equals(path, FirewallStorage.InstalledBrowserPath, StringComparison.OrdinalIgnoreCase) &&
               File.Exists(path)
            ? path
            : null;
    }
}
