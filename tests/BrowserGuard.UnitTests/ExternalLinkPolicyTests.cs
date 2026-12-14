using BrowserGuard.Core.Policy;

namespace BrowserGuard.UnitTests;

public sealed class ExternalLinkPolicyTests
{
    [Theory]
    [InlineData("https://claude.ai/chat")]
    [InlineData("https://api.claude.ai/x")]
    [InlineData("https://accounts.google.com/o/oauth2/v2/auth")]
    [InlineData("https://www.anthropic.com/legal")]
    public void OfficialHostsStayInApp(string url) =>
        Assert.True(ExternalLinkPolicy.IsAllowedInApp(url));

    [Theory]
    [InlineData("https://example.com/")]
    [InlineData("https://docs.anthropic.com.evil.test/")]
    [InlineData("http://claude.ai.evil.test/")]
    public void ThirdPartyRequiresConfirmation(string url)
    {
        Assert.True(ExternalLinkPolicy.RequiresConfirmation(url));
        Assert.False(ExternalLinkPolicy.IsAllowedInApp(url));
    }

    [Theory]
    [InlineData("javascript:alert(1)")]
    [InlineData("file:///C:/secret.txt")]
    [InlineData("mailto:test@example.com")]
    [InlineData("")]
    [InlineData(null)]
    public void UnsafeSchemesAreNeverOpened(string? url)
    {
        Assert.False(ExternalLinkPolicy.IsSafeExternalUrl(url));
        Assert.False(ExternalLinkPolicy.RequiresConfirmation(url));
    }
}
