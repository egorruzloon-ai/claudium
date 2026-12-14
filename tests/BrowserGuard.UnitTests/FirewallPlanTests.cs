using System.Net;
using BrowserGuard.Core.Firewall;
using BrowserGuard.Core.Models;

namespace BrowserGuard.UnitTests;

public sealed class FirewallPlanBuilderTests
{
    private const string Chrome = @"C:\Program Files\Chromium\Application\chrome.exe";

    [Fact]
    public void ModeA_BlocksTcpAndUdpAndCrashpad()
    {
        var plan = FirewallPlanBuilder.Build(IsolationMode.LoopbackOnly, [Chrome]);

        Assert.Equal(3, plan.Rules.Count);
        Assert.Contains(plan.Rules, r => r.Protocol == FirewallProtocol.Tcp && r.RemoteAddresses is null);
        Assert.Contains(plan.Rules, r => r.Protocol == FirewallProtocol.Udp && r.RemoteAddresses is null);
        Assert.Contains(plan.Rules, r => r.ApplicationPath.EndsWith("crashpad_handler.exe", StringComparison.OrdinalIgnoreCase));
        Assert.All(plan.Rules, r => Assert.StartsWith("BrowserGuard-", r.Name));
        Assert.All(plan.Rules, r => Assert.Equal(Chrome, r.ApplicationPath.Replace(
            "crashpad_handler.exe", "chrome.exe", StringComparison.OrdinalIgnoreCase)
            .Equals(Chrome, StringComparison.OrdinalIgnoreCase) ? Chrome : r.ApplicationPath));
    }

    [Fact]
    public void ModeA_DoesNotRestrictRemoteAddresses()
    {
        var plan = FirewallPlanBuilder.Build(IsolationMode.LoopbackOnly, [Chrome]);

        Assert.All(plan.Rules, rule => Assert.Null(rule.RemoteAddresses));
    }

    [Fact]
    public void ModeB_BlocksThirtyTwoIpv4BlocksPlusUdpIpv6AndCrashpad()
    {
        var proxy = IPAddress.Parse("203.0.113.7");
        var plan = FirewallPlanBuilder.Build(IsolationMode.AllowOnlyProxy, [Chrome], proxy);

        var ipv4Blocks = plan.Rules.Where(r => r.Name.Contains("-v4-", StringComparison.Ordinal)).ToArray();
        Assert.Equal(32, ipv4Blocks.Length);
        Assert.DoesNotContain(ipv4Blocks, r => r.RemoteAddresses == "203.0.113.7/32");

        Assert.Contains(plan.Rules, r => r.Protocol == FirewallProtocol.Udp && r.RemoteAddresses is null);
        Assert.Contains(plan.Rules, r => r.RemoteAddresses == "::/1,8000::/1");
        Assert.Contains(plan.Rules, r => r.ApplicationPath.EndsWith("crashpad_handler.exe", StringComparison.OrdinalIgnoreCase));
        Assert.Equal("203.0.113.7", plan.ProxyIp);
    }

    [Fact]
    public void Ipv6BlockUsesTwoHalvesBecauseWindowsRejectsSlashZero()
    {
        var plan = FirewallPlanBuilder.Build(
            IsolationMode.AllowOnlyProxy,
            [Chrome],
            IPAddress.Parse("203.0.113.7"));

        var v6 = Assert.Single(plan.Rules, r => r.Name.EndsWith("-v6", StringComparison.Ordinal));
        Assert.DoesNotContain("/0", v6.RemoteAddresses);
        Assert.Equal(FirewallPlanBuilder.AllIpv6, v6.RemoteAddresses);
    }

    [Fact]
    public void ModeB_RequiresIpv4ProxyAddress()
    {
        Assert.Throws<ArgumentException>(() =>
            FirewallPlanBuilder.Build(IsolationMode.AllowOnlyProxy, [Chrome], null));

        Assert.Throws<ArgumentException>(() =>
            FirewallPlanBuilder.Build(IsolationMode.AllowOnlyProxy, [Chrome], IPAddress.Parse("2001:db8::1")));
    }

    [Fact]
    public void DisabledMode_IsRejected()
    {
        Assert.Throws<ArgumentException>(() =>
            FirewallPlanBuilder.Build(IsolationMode.Disabled, [Chrome]));
    }

    [Fact]
    public void RelativePath_IsRejected()
    {
        Assert.Throws<ArgumentException>(() =>
            FirewallPlanBuilder.Build(IsolationMode.LoopbackOnly, ["chrome.exe"]));
    }

    [Fact]
    public void DuplicatePaths_ProduceOneRuleSet()
    {
        var plan = FirewallPlanBuilder.Build(IsolationMode.LoopbackOnly, [Chrome, Chrome.ToUpperInvariant()]);

        Assert.Equal(3, plan.Rules.Count);
    }

    [Fact]
    public void RuleNames_AreUnique()
    {
        var plan = FirewallPlanBuilder.Build(
            IsolationMode.AllowOnlyProxy,
            [Chrome, @"D:\Chromium\chrome.exe"],
            IPAddress.Parse("198.51.100.9"));

        Assert.Equal(plan.Rules.Count, plan.Rules.Select(r => r.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count());
    }
}

public sealed class FirewallJournalTests
{
    private static FirewallPlan Plan() => FirewallPlanBuilder.Build(
        IsolationMode.LoopbackOnly,
        [@"C:\Chrome\chrome.exe"]);

    [Fact]
    public void Create_CopiesPlanData()
    {
        var plan = Plan();
        var journal = FirewallJournal.Create(plan, "S-1-5-21-1", DateTimeOffset.UnixEpoch);

        Assert.Equal(IsolationMode.LoopbackOnly, journal.Mode);
        Assert.Equal(plan.RuleNames, journal.RuleNames);
        Assert.Equal("S-1-5-21-1", journal.OwnerSid);
        Assert.True(journal.IsSchemaSupported);
    }

    [Fact]
    public void ForeignRuleNames_AreNeverRemovable()
    {
        var journal = new FirewallJournal
        {
            RuleNames = ["BrowserGuard-A-TCP", "SomeOtherProduct", "BrowserGuard-"],
        };

        Assert.Equal(
            new[] { "BrowserGuard-A-TCP", "BrowserGuard-" },
            journal.GetRemovableRuleNames());
        Assert.Equal(new[] { "SomeOtherProduct" }, journal.GetRejectedRuleNames());
    }

    [Fact]
    public void FutureSchema_IsRejected()
    {
        var journal = new FirewallJournal { SchemaVersion = 99 };

        Assert.False(journal.IsSchemaSupported);
    }
}
