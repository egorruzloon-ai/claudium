using System.Net;
using BrowserGuard.Core.Chromium;
using BrowserGuard.Core.Diagnostics;
using BrowserGuard.Core.Firewall;
using BrowserGuard.Core.Models;
using BrowserGuard.Core.Proxy;
using BrowserGuard.Core.Security;

namespace BrowserGuard.UnitTests;

public sealed class ProxySettingsValidatorTests
{
    [Fact]
    public void ValidSocks5Settings_AreAccepted()
    {
        var result = ProxySettingsValidator.Validate(new ProxySettings
        {
            Host = "203.0.113.10",
            Port = 1080,
            Protocol = ProxyProtocol.Socks5,
            Username = "user",
        });

        Assert.True(result.IsValid);
        Assert.Empty(result.Errors);
    }

    [Theory]
    [InlineData("", 1080)]
    [InlineData("   ", 1080)]
    [InlineData("203.0.113.10", 0)]
    [InlineData("203.0.113.10", 65536)]
    [InlineData("not a host!", 1080)]
    public void InvalidSettings_AreRejected(string host, int port)
    {
        var result = ProxySettingsValidator.Validate(new ProxySettings { Host = host, Port = port });

        Assert.False(result.IsValid);
        Assert.NotEmpty(result.Errors);
    }

    [Fact]
    public void HostnameIsAccepted()
    {
        var result = ProxySettingsValidator.Validate(new ProxySettings
        {
            Host = "us-1.proxy.example.net",
            Port = 1080,
        });

        Assert.True(result.IsValid);
    }
}

public sealed class ChromiumLaunchPlanBuilderTests
{
    private static readonly RelayEndpoint Relay = new() { Host = "127.0.0.1", Port = 54321 };
    private const string PacUrl = "http://127.0.0.1:54322/proxy.pac";

    [Fact]
    public void PlanUsesAppModeAndTheLocalPac()
    {
        var plan = ChromiumLaunchPlanBuilder.Create("chrome.exe", "profile", Relay, PacUrl);

        Assert.Contains($"--user-data-dir={plan.ProfileDirectory}", plan.Arguments);
        Assert.Contains($"--proxy-pac-url={PacUrl}", plan.Arguments);
        Assert.Equal("socks5://127.0.0.1:54321", plan.ProxyServer);
        Assert.Contains($"--app={ChromiumLaunchPlanBuilder.DefaultStartUrl}", plan.Arguments);
        Assert.DoesNotContain(plan.Arguments, a => a.StartsWith("--proxy-server=", StringComparison.Ordinal));
        Assert.DoesNotContain(ChromiumLaunchPlanBuilder.DefaultStartUrl, plan.Arguments);
        Assert.Contains("--disable-quic", plan.Arguments);
        Assert.Contains("--lang=en-US", plan.Arguments);
        Assert.Contains("--accept-lang=en-US", plan.Arguments);
        Assert.Equal("--webrtc-ip-handling-policy=disable_non_proxied_udp",
            Assert.Single(plan.Arguments, a => a.Contains("webrtc-ip-handling-policy", StringComparison.Ordinal)));
    }

    [Fact]
    public void PlanNeverContainsForbiddenSecurityFlags()
    {
        var plan = ChromiumLaunchPlanBuilder.Create("chrome.exe", "profile", Relay, PacUrl);

        foreach (var forbidden in ChromiumLaunchPlanBuilder.ForbiddenFlags)
        {
            Assert.DoesNotContain(plan.Arguments, a =>
                a.Equals(forbidden, StringComparison.OrdinalIgnoreCase) ||
                a.StartsWith(forbidden + "=", StringComparison.OrdinalIgnoreCase));
        }
    }

    [Theory]
    [InlineData("http://proxy.example/proxy.pac")]
    [InlineData("file:///C:/proxy.pac")]
    [InlineData("http://user@127.0.0.1/proxy.pac")]
    [InlineData("")]
    public void NonLocalPac_IsRejected(string pacUrl)
    {
        Assert.Throws<ArgumentException>(() =>
            ChromiumLaunchPlanBuilder.Create("chrome.exe", "profile", Relay, pacUrl));
    }

    [Theory]
    [InlineData("203.0.113.1", 54321)]
    [InlineData("127.0.0.1", 0)]
    public void InvalidRelay_IsRejected(string host, int port)
    {
        var relay = new RelayEndpoint { Host = host, Port = port };
        Assert.Throws<ArgumentException>(() =>
            ChromiumLaunchPlanBuilder.Create("chrome.exe", "profile", relay, PacUrl));
    }

    [Fact]
    public void EmptyExecutablePath_IsRejected()
    {
        Assert.Throws<ArgumentException>(() => ChromiumLaunchPlanBuilder.Create("", "profile", Relay, PacUrl));
    }
}

public sealed class SecretRedactorTests
{
    [Fact]
    public void KnownSecretIsReplaced()
    {
        var text = "proxy failed for user alice with password s3cr3t-value";

        var redacted = SecretRedactor.Redact(text, "s3cr3t-value");

        Assert.DoesNotContain("s3cr3t-value", redacted);
        Assert.Contains(SecretRedactor.Mask, redacted);
    }

    [Theory]
    [InlineData("password=hunter2", "hunter2")]
    [InlineData("{\"password\":\"hunter2\"}", "hunter2")]
    [InlineData("https://user:hunter2@proxy.example.com", "hunter2")]
    [InlineData("authorization: Bearer abcdef", "abcdef")]
    public void PatternsAreRedacted(string text, string secret)
    {
        var redacted = SecretRedactor.Redact(text);

        Assert.DoesNotContain(secret, redacted);
    }

    [Fact]
    public void NullAndEmptyAreSafe()
    {
        Assert.Equal(string.Empty, SecretRedactor.Redact(null));
        Assert.Equal(string.Empty, SecretRedactor.Redact(string.Empty, "x"));
    }
}

public sealed class CidrRangeTests
{
    [Fact]
    public void ComplementHas32DisjointBlocksAndExcludesTheAddress()
    {
        var address = IPAddress.Parse("203.0.113.7");
        var blocks = CidrRange.ComplementOf(address);

        Assert.Equal(32, blocks.Count);
        Assert.DoesNotContain(blocks, b => b.Contains(address));

        ulong total = 0;
        foreach (var block in blocks)
        {
            total += 1UL << (32 - block.PrefixLength);
        }

        Assert.Equal((1UL << 32) - 1, total);
    }

    [Fact]
    public void ComplementCoversOtherAddresses()
    {
        var blocks = CidrRange.ComplementOf(IPAddress.Parse("203.0.113.7"));

        foreach (var candidate in new[] { "0.0.0.0", "255.255.255.255", "203.0.113.6", "203.0.113.8", "8.8.8.8" })
        {
            var ip = IPAddress.Parse(candidate);
            Assert.Contains(blocks, b => b.Contains(ip));
        }
    }

    [Fact]
    public void CidrStringsAreWellFormed()
    {
        var blocks = CidrRange.ComplementOf(IPAddress.Parse("203.0.113.7"));

        Assert.Contains("0.0.0.0/1", blocks.Select(b => b.ToCidr()));
        Assert.Contains("128.0.0.0/2", blocks.Select(b => b.ToCidr()));
        Assert.Contains("224.0.0.0/3", blocks.Select(b => b.ToCidr()));
    }

    [Fact]
    public void Ipv6IsRejected()
    {
        Assert.Throws<ArgumentException>(() => CidrRange.ComplementOf(IPAddress.Parse("2001:db8::1")));
    }
}

public sealed class DiagnosticReportBuilderTests
{
    private static readonly (string Key, string Title)[] Expected =
    [
        ("a", "A"),
        ("b", "B"),
    ];

    [Fact]
    public void MissingChecksBecomeNotRun()
    {
        var report = DiagnosticReportBuilder.Build(
            [DiagnosticReportBuilder.Success("a", "A", "ok", TimeSpan.Zero)],
            Expected,
            DateTimeOffset.UtcNow);

        Assert.Equal(2, report.Checks.Count);
        Assert.Equal(CheckState.NotRun, report.Find("b")!.State);
        Assert.Equal(CheckState.NotRun, report.Overall);
    }

    [Fact]
    public void FailureWinsOverSuccess()
    {
        var report = DiagnosticReportBuilder.Build(
            [
                DiagnosticReportBuilder.Success("a", "A", "ok", TimeSpan.Zero),
                DiagnosticReportBuilder.Failure("b", "B", "broken"),
            ],
            Expected,
            DateTimeOffset.UtcNow);

        Assert.Equal(CheckState.Failure, report.Overall);
    }

    [Fact]
    public void AllSuccessIsSuccess()
    {
        var report = DiagnosticReportBuilder.Build(
            [
                DiagnosticReportBuilder.Success("a", "A", "ok", TimeSpan.Zero),
                DiagnosticReportBuilder.Success("b", "B", "ok", TimeSpan.Zero),
            ],
            Expected,
            DateTimeOffset.UtcNow);

        Assert.Equal(CheckState.Success, report.Overall);
    }

    [Fact]
    public void EmptyReportIsNotSuccess()
    {
        Assert.Equal(CheckState.NotRun, DiagnosticReport.Empty.Overall);
    }
}
