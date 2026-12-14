using BrowserGuard.Core.Broker;
using BrowserGuard.Core.Models;

namespace BrowserGuard.UnitTests;

public sealed class FirewallServicePolicyTests
{
    private const string Browser = @"C:\Program Files\Claudium.Firewall\browser\chrome.exe";
    private const string Broker = @"C:\Program Files\Claudium.Firewall\bin\BrowserGuard.FirewallBroker.exe";

    [Fact]
    public void ServiceAcceptsOnlyTheApprovedBrowserAndMode()
    {
        var request = new BrokerRequest
        {
            Command = BrokerCommand.Apply,
            BrowserPath = Browser,
            Mode = IsolationMode.LoopbackOnly,
        };

        Assert.Null(BrokerRequestValidator.ValidateService(request, Browser));
        Assert.NotNull(BrokerRequestValidator.ValidateService(request with
        {
            BrowserPath = @"C:\Other\chrome.exe",
        }, Browser));
        Assert.NotNull(BrokerRequestValidator.ValidateService(request with
        {
            Mode = IsolationMode.AllowOnlyProxy,
            ProxyIp = "192.0.2.1",
        }, Browser));
        Assert.NotNull(BrokerRequestValidator.ValidateService(request with { Token = "unexpected" }, Browser));
    }

    [Fact]
    public void LaunchVerificationIsLimitedToTheInstalledBrowser()
    {
        var request = new BrokerRequest { Command = BrokerCommand.VerifyLaunch, BrowserPath = Browser, BrowserProcessId = 42 };
        Assert.Null(BrokerRequestValidator.ValidateService(request, Browser));
        Assert.NotNull(BrokerRequestValidator.ValidateService(request with
        {
            BrowserPath = @"C:\Program Files\Google\Chrome\Application\chrome.exe",
        }, Browser));
        Assert.NotNull(BrokerRequestValidator.ValidateService(request with { BrowserPath = null }, Browser));
        Assert.NotNull(BrokerRequestValidator.ValidateService(request with { BrowserProcessId = null }, Browser));
    }

    [Fact]
    public void RestoreDoesNotAcceptPathsOrProxyParameters()
    {
        var request = new BrokerRequest { Command = BrokerCommand.Remove };

        Assert.Null(BrokerRequestValidator.ValidateService(request, Browser));
        Assert.NotNull(BrokerRequestValidator.ValidateService(request with { BrowserPath = Browser }, Browser));
        Assert.NotNull(BrokerRequestValidator.ValidateService(request with { ProxyIp = "192.0.2.1" }, Browser));
    }

    [Fact]
    public void ServiceRejectsUnsupportedSchemaCommandsAndMissingRequests()
    {
        var request = new BrokerRequest { Command = BrokerCommand.GetStatus };

        Assert.Null(BrokerRequestValidator.ValidateService(request, Browser));
        Assert.NotNull(BrokerRequestValidator.ValidateService(null, Browser));
        Assert.NotNull(BrokerRequestValidator.ValidateService(request with { SchemaVersion = 2 }, Browser));
        Assert.NotNull(BrokerRequestValidator.ValidateService(request with { Command = (BrokerCommand)99 }, Browser));
    }

    [Theory]
    [InlineData("chrome.exe")]
    [InlineData("")]
    [InlineData(null)]
    public void ServiceRejectsInvalidApplyPaths(string? path)
    {
        var request = new BrokerRequest
        {
            Command = BrokerCommand.Apply,
            BrowserPath = path,
            Mode = IsolationMode.LoopbackOnly,
        };

        Assert.NotNull(BrokerRequestValidator.ValidateService(request, Browser));
    }

    [Fact]
    public void OnlyTheInstalledServiceCommandSuppliesTheBrowserPath()
    {
        var image = FirewallServiceIdentity.BuildImagePath(Broker, Browser);

        Assert.Equal(Browser, FirewallServiceIdentity.ReadBrowserPath(image, Broker));
        Assert.Null(FirewallServiceIdentity.ReadBrowserPath(image + " --other", Broker));
        Assert.Null(FirewallServiceIdentity.ReadBrowserPath(image, @"C:\Other\Broker.exe"));
    }
}
