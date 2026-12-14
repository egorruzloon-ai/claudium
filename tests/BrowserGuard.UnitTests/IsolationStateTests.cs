using BrowserGuard.Core.Firewall;
using BrowserGuard.Core.Models;

namespace BrowserGuard.UnitTests;

public sealed class VerifiedFirewallStateTests
{
    [Theory]
    [InlineData("10.0.0.0/255.0.0.0", "10.0.0.0/8", true)]
    [InlineData("10.0.0.0-10.255.255.255", "10.0.0.0/8", true)]
    [InlineData("8000::/1,::/1", "::/1,8000::/1", true)]
    [InlineData("8000::/1", "::/1,8000::/1", false)]
    [InlineData("10.0.0.0/9", "10.0.0.0/8", false)]
    [InlineData("*", "10.0.0.0/8", false)]
    [InlineData("10.0.0.0/255.0.255.0", "10.0.0.0/8", false)]
    [InlineData("*", null, true)]
    public void AddressCoverageMatchesWindowsRuleSyntax(string actual, string? expected, bool matches)
    {
        Assert.Equal(matches, FirewallAddressSet.Matches(actual, expected));
    }

    [Theory]
    [InlineData("BrowserGuard-A-TCP")]
    [InlineData("OtherProductRule")]
    public void RejectsIncompleteOrMismatchedJournal(string unexpected)
    {
        var plan = FirewallPlanBuilder.Build(IsolationMode.LoopbackOnly, [@"C:\Chrome\chrome.exe"]);
        var journal = FirewallJournal.Create(plan, "S-1-5-21-1", DateTimeOffset.UtcNow);

        Assert.Equal(plan.RuleNames, journal.ToPlan().RuleNames);
        Assert.Throws<InvalidDataException>(() => (journal with { RuleNames = [unexpected] }).ToPlan());
    }

    [Fact]
    public void NullRuleListFromDiskIsRejected()
    {
        Assert.False(FirewallJournalSerializer.TryParse("""{"RuleNames":null}""", out _));
    }
}
