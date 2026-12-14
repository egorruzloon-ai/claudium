using BrowserGuard.Core.Firewall;
using BrowserGuard.Core.Models;

namespace BrowserGuard.UnitTests;

public sealed class FirewallJournalSerializerTests
{
    [Fact]
    public void RoundTrip_PreservesEverything()
    {
        var plan = FirewallPlanBuilder.Build(IsolationMode.AllowOnlyProxy, [@"C:\Chrome\chrome.exe"],
            System.Net.IPAddress.Parse("203.0.113.7"));
        var journal = FirewallJournal.Create(plan, "S-1-5-21-1", DateTimeOffset.UnixEpoch);

        var json = FirewallJournalSerializer.Serialize(journal);

        Assert.True(FirewallJournalSerializer.TryParse(json, out var parsed));
        Assert.Equal(journal.Mode, parsed.Mode);
        Assert.Equal(journal.RuleNames, parsed.RuleNames);
        Assert.Equal(journal.ProxyIp, parsed.ProxyIp);
        Assert.Equal(journal.OwnerSid, parsed.OwnerSid);
        Assert.Contains("AllowOnlyProxy", json);
        Assert.Equal(plan.Rules, parsed.ToPlan().Rules);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("[]")]
    [InlineData("{}")]
    public void InvalidInput_IsRejected(string? json)
    {
        Assert.False(FirewallJournalSerializer.TryParse(json, out _));
    }

    [Fact]
    public void SchemaVersionIsWritten()
    {
        var json = FirewallJournalSerializer.Serialize(new FirewallJournal { RuleNames = ["BrowserGuard-X"] });

        Assert.Contains("\"SchemaVersion\": 1", json);
    }
}
