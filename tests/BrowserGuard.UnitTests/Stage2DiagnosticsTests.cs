using BrowserGuard.Core.Abstractions;
using BrowserGuard.Core.Diagnostics;
using BrowserGuard.Core.Models;
using BrowserGuard.Network;
using Microsoft.Extensions.Logging.Abstractions;

namespace BrowserGuard.UnitTests;

public sealed class IpChangeDetectorTests
{
    [Fact]
    public void NoBaseline_IsUnknown()
    {
        Assert.Equal(IpChange.Unknown, IpChangeDetector.Compare(null, "203.0.113.7"));
        Assert.Equal(IpChange.Unknown, IpChangeDetector.Compare("", "203.0.113.7"));
    }

    [Fact]
    public void MissingCurrentAddress_IsUnknown()
    {
        Assert.Equal(IpChange.Unknown, IpChangeDetector.Compare("203.0.113.7", null));
    }

    [Fact]
    public void SameAddress_IsUnchanged()
    {
        Assert.Equal(IpChange.Unchanged, IpChangeDetector.Compare("203.0.113.7", "203.0.113.7"));
    }

    [Fact]
    public void DifferentAddress_IsChanged()
    {
        Assert.Equal(IpChange.Changed, IpChangeDetector.Compare("203.0.113.7", "198.51.100.9"));
    }

    [Fact]
    public void NonIpv4Baseline_IsUnknown()
    {
        Assert.Equal(IpChange.Unknown, IpChangeDetector.Compare("not-an-ip", "203.0.113.7"));
    }
}

public sealed class LatencyPolicyTests
{
    [Theory]
    [InlineData(0, LatencyPolicy.Rating.Good)]
    [InlineData(1499, LatencyPolicy.Rating.Good)]
    [InlineData(1500, LatencyPolicy.Rating.Acceptable)]
    [InlineData(2999, LatencyPolicy.Rating.Acceptable)]
    [InlineData(3000, LatencyPolicy.Rating.Poor)]
    public void Rate_UsesDocumentedThresholds(int milliseconds, LatencyPolicy.Rating expected)
    {
        Assert.Equal(expected, LatencyPolicy.Rate(TimeSpan.FromMilliseconds(milliseconds)));
    }
}

public sealed class EdnsResponseParserTests
{
    [Fact]
    public void ValidResponse_ReturnsResolverAddress()
    {
        const string json = """
            {"dns":{"ip":"198.51.100.53","geo":"Test"},"edns":{"ip":"203.0.113.9"}}
            """;

        Assert.True(EdnsResponseParser.TryParse(json, out var ip));
        Assert.Equal("198.51.100.53", ip);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("{}")]
    [InlineData("{\"dns\":{\"ip\":\"not-an-ip\"}}")]
    [InlineData("{\"dns\":\"text\"}")]
    [InlineData("[]")]
    public void InvalidResponse_IsRejected(string json)
    {
        Assert.False(EdnsResponseParser.TryParse(json, out _));
    }
}

public sealed class WebRtcCandidateAnalyzerTests
{
    [Fact]
    public void PrivateAndMdnsCandidates_AreNotLeaks()
    {
        var result = WebRtcCandidateAnalyzer.Analyze(
            [
                "candidate:1 1 udp 2113937151 192.168.1.20 5000 typ host generation 0",
                "candidate:2 1 udp 2113937151 8b1e5f.local 5001 typ host generation 0",
                "candidate:3 1 udp 2113937151 fe80::1 5002 typ host generation 0",
            ],
            "203.0.113.7");

        Assert.Equal(3, result.CandidateCount);
        Assert.Empty(result.LeakedAddresses);
    }

    [Fact]
    public void PublicReflexiveAddressEqualToProxy_IsNotALeak()
    {
        var result = WebRtcCandidateAnalyzer.Analyze(
            ["candidate:4 1 udp 1677729535 203.0.113.7 6000 typ srflx raddr 0.0.0.0 rport 0"],
            "203.0.113.7");

        Assert.Empty(result.LeakedAddresses);
        Assert.Single(result.PublicAddresses);
    }

    [Fact]
    public void PublicReflexiveAddressDifferentFromProxy_IsALeak()
    {
        var result = WebRtcCandidateAnalyzer.Analyze(
            ["candidate:5 1 udp 1677729535 198.51.100.9 6001 typ srflx raddr 0.0.0.0 rport 0"],
            "203.0.113.7");

        Assert.Equal(new[] { "198.51.100.9" }, result.LeakedAddresses);
    }

    [Fact]
    public void PublicHostCandidate_IsALeak()
    {
        var result = WebRtcCandidateAnalyzer.Analyze(
            ["candidate:6 1 udp 2113937151 198.51.100.9 6002 typ host"],
            "198.51.100.9");

        Assert.Single(result.LeakedAddresses);
    }

    [Fact]
    public void Ipv6PublicCandidate_IsALeak()
    {
        var result = WebRtcCandidateAnalyzer.Analyze(
            ["candidate:7 1 udp 1677729535 2001:db8::5 6003 typ srflx raddr :: rport 0"],
            "203.0.113.7");

        Assert.Single(result.LeakedAddresses);
    }
}

public sealed class ConnectivityDiagnosticsTests
{
    private static readonly ProxySettings Proxy = new()
    {
        Host = "203.0.113.10",
        Port = 1080,
        Protocol = ProxyProtocol.Socks5,
        Username = "user",
    };

    private static DiagnosticsRequest Request(bool webRtc = true) => new()
    {
        Proxy = Proxy,
        Password = "secret",
        ChromiumPath = "/opt/chrome",
        WebRtcEnabled = webRtc,
    };

    [Fact]
    public async Task DiagnosticsAcceptsTheProbeFromTheCurrentLaunch()
    {
        var probe = new StubProbe { Result = new ProxyProbeResult() };
        var diagnostics = Create(probe);

        var report = await diagnostics.RunAsync(Request() with { RecentProxyProbe = SuccessfulProbe().Result });

        Assert.Equal(0, probe.Calls);
        Assert.Equal(CheckState.Success, report.Find(DiagnosticKeys.ProxyAuth)?.State);
    }

    [Fact]
    public async Task FailedProxy_ProducesNoGreenNetworkChecks()
    {
        var diagnostics = Create(new StubProbe
        {
            Result = new ProxyProbeResult
            {
                TcpReachable = false,
                AuthenticationSucceeded = false,
                Error = "Прокси недоступен.",
            },
        });

        var report = await diagnostics.RunAsync(Request());

        Assert.Equal(CheckState.Failure, report.Overall);
        Assert.Equal(CheckState.Failure, report.Find(DiagnosticKeys.ProxyTcp)?.State);
        foreach (var key in new[]
                 {
                     DiagnosticKeys.ProxyAuth,
                     DiagnosticKeys.ExternalIpv4,
                     DiagnosticKeys.ExternalIpv4Change,
                     DiagnosticKeys.ExternalIpv6,
                     DiagnosticKeys.Dns,
                     DiagnosticKeys.Latency,
                     DiagnosticKeys.Https,
                     DiagnosticKeys.WebRtc,
                 })
        {
            Assert.Equal(CheckState.NotRun, report.Find(key)?.State);
        }
    }

    [Fact]
    public async Task SuccessfulRun_MarksEveryExpectedCheck()
    {
        var diagnostics = Create(new StubProbe
        {
            Result = new ProxyProbeResult
            {
                TcpReachable = true,
                AuthenticationSucceeded = true,
                Latency = TimeSpan.FromMilliseconds(120),
            },
        });

        var report = await diagnostics.RunAsync(Request());

        Assert.Equal(CheckState.Success, report.Overall);
        Assert.All(DiagnosticKeys.Expected, key => Assert.NotNull(report.Find(key.Key)));
    }

    [Fact]
    public async Task MissingIpv6ResultDoesNotConfirmBlocking()
    {
        var report = await Create(SuccessfulProbe(), ipv6: null).RunAsync(Request());

        Assert.Equal(CheckState.NotRun, report.Find(DiagnosticKeys.ExternalIpv6)?.State);
        Assert.Equal(CheckState.NotRun, report.Overall);
    }

    [Fact]
    public async Task IsolationResultIsPublishedWhileIpv6IsStillPending()
    {
        var ipv6 = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var isolation = new TaskCompletionSource<DiagnosticCheck>(TaskCreationOptions.RunContinuationsAsynchronously);
        var diagnostics = Create(SuccessfulProbe(), pendingIpv6: ipv6.Task);
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var run = diagnostics.RunAsync(Request(), limit.Token, new CaptureIsolation(isolation));

        try
        {
            Assert.Equal(CheckState.Success, (await isolation.Task.WaitAsync(limit.Token)).State);
            Assert.False(run.IsCompleted);
        }
        finally
        {
            ipv6.TrySetResult("2001:db8::1");
            await run;
        }
    }

    private sealed class CaptureIsolation(TaskCompletionSource<DiagnosticCheck> isolation) : IProgress<DiagnosticCheck>
    {
        public void Report(DiagnosticCheck value)
        {
            if (value.Key == DiagnosticKeys.Isolation)
            {
                isolation.TrySetResult(value);
            }
        }
    }

    [Fact]
    public async Task ChangedAddress_IsReportedAsFailure()
    {
        var store = new StubStateStore
        {
            State = new DiagnosticState { LastExternalIpv4 = "198.51.100.1" },
        };
        var diagnostics = Create(SuccessfulProbe(), state: store);

        var report = await diagnostics.RunAsync(Request());

        Assert.Equal(CheckState.Failure, report.Find(DiagnosticKeys.ExternalIpv4Change)?.State);
        Assert.Equal(CheckState.Failure, report.Overall);
        Assert.Equal("203.0.113.7", store.State.LastExternalIpv4);
    }

    [Fact]
    public async Task SameAddress_IsReportedAsSuccess()
    {
        var store = new StubStateStore
        {
            State = new DiagnosticState { LastExternalIpv4 = "203.0.113.7" },
        };
        var diagnostics = Create(SuccessfulProbe(), state: store);

        var report = await diagnostics.RunAsync(Request());

        Assert.Equal(CheckState.Success, report.Find(DiagnosticKeys.ExternalIpv4Change)?.State);
    }

    [Fact]
    public async Task WebRtcLeak_IsAFailure()
    {
        var webRtc = new StubWebRtc
        {
            Result = new WebRtcProbeResult
            {
                Ran = true,
                LeakDetected = true,
                Details = "Публичные адреса вне прокси: 198.51.100.9.",
            },
        };
        var diagnostics = Create(SuccessfulProbe(), webRtc: webRtc);

        var report = await diagnostics.RunAsync(Request());

        Assert.Equal(CheckState.Failure, report.Find(DiagnosticKeys.WebRtc)?.State);
    }

    [Fact]
    public async Task DisabledWebRtc_RemovesTheCheckFromTheReport()
    {
        var diagnostics = Create(SuccessfulProbe());

        var report = await diagnostics.RunAsync(Request(webRtc: false));

        Assert.Null(report.Find(DiagnosticKeys.WebRtc));
        Assert.Equal(CheckState.Success, report.Overall);
    }

    [Theory]
    [InlineData(IsolationMode.Disabled, false)]
    [InlineData(IsolationMode.AllowOnlyProxy, true)]
    public async Task IsolationWithoutConfirmedLoopbackRules_IsAFailure(IsolationMode mode, bool applied)
    {
        var diagnostics = Create(SuccessfulProbe(), firewall: new StubFirewall
        {
            State = new IsolationState { Mode = mode, Applied = applied },
        });

        var report = await diagnostics.RunAsync(Request());

        Assert.Equal(CheckState.Failure, report.Find(DiagnosticKeys.Isolation)?.State);
    }

    [Fact]
    public async Task MissingDnsResolver_IsAFailure()
    {
        var dns = new StubDns { Result = null };
        var diagnostics = Create(SuccessfulProbe(), dns: dns);

        var report = await diagnostics.RunAsync(Request(webRtc: false));

        Assert.Equal(CheckState.Failure, report.Find(DiagnosticKeys.Dns)?.State);
    }

    private static StubProbe SuccessfulProbe() => new()
    {
        Result = new ProxyProbeResult
        {
            TcpReachable = true,
            AuthenticationSucceeded = true,
            Latency = TimeSpan.FromMilliseconds(120),
        },
    };

    private static ConnectivityDiagnostics Create(
        StubProbe probe,
        StubDns? dns = null,
        StubWebRtc? webRtc = null,
        StubFirewall? firewall = null,
        StubStateStore? state = null,
        string? ipv6 = "2001:db8::1",
        Task<string?>? pendingIpv6 = null) =>
        new(
            probe,
            new StubIp { Ipv4 = "203.0.113.7" },
            new StubIp { Ipv6 = ipv6, PendingIpv6 = pendingIpv6 },
            dns ?? new StubDns { Result = new DnsProbeResult { ResolverIp = "198.51.100.53" } },
            webRtc ?? new StubWebRtc
            {
                Result = new WebRtcProbeResult
                {
                    Ran = true,
                    LeakDetected = false,
                    Details = "Кандидатов: 1, публичных адресов вне прокси нет.",
                },
            },
            firewall ?? new StubFirewall(),
            state ?? new StubStateStore(),
            NullLogger<ConnectivityDiagnostics>.Instance);

    private sealed class StubProbe : IProxyProbe
    {
        public required ProxyProbeResult Result { get; init; }

        public int Calls { get; private set; }

        public Task<ProxyProbeResult> ProbeAsync(
            ProxySettings settings,
            string? password,
            CancellationToken cancellationToken = default)
        {
            Calls++;
            return Task.FromResult(Result);
        }
    }

    private sealed class StubIp : IExternalIpProvider, IExternalIpv6Provider
    {
        public string? Ipv4 { get; init; }

        public string? Ipv6 { get; init; }

        public Task<string?>? PendingIpv6 { get; init; }

        public Task<string?> GetExternalIpv4Async(
            ProxySettings settings,
            string? password,
            CancellationToken cancellationToken = default) => Task.FromResult(Ipv4);

        public Task<string?> GetExternalIpv6Async(
            ProxySettings settings,
            string? password,
            CancellationToken cancellationToken = default) =>
            PendingIpv6?.WaitAsync(cancellationToken) ?? Task.FromResult(Ipv6);
    }

    private sealed class StubDns : IDnsProbe
    {
        public DnsProbeResult? Result { get; init; }

        public Task<DnsProbeResult?> ResolveAsync(
            ProxySettings settings,
            string? password,
            CancellationToken cancellationToken = default) => Task.FromResult(Result);
    }

    private sealed class StubWebRtc : IWebRtcProbe
    {
        public WebRtcProbeResult Result { get; init; } = WebRtcProbeResult.NotRun("not configured");

        public Task<WebRtcProbeResult> ProbeAsync(
            ProxySettings settings,
            string? password,
            string chromiumPath,
            string? proxyExitIpv4,
            CancellationToken cancellationToken = default) => Task.FromResult(Result);
    }

    private sealed class StubFirewall : IFirewallController
    {
        public bool IsSupported => true;

        public IsolationState State { get; init; } = new()
        {
            Applied = true,
            Mode = IsolationMode.LoopbackOnly,
            RuleCount = 3,
        };

        public Task<IsolationState> GetStateAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(State);

        public Task<IsolationState> ApplyAsync(
            string browserExecutablePath,
            CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public Task ConfirmLaunchAsync(string executable, int processId, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public Task RestoreAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;

        public string? GetJournalExecutablePath() => null;
    }

    private sealed class StubStateStore : IDiagnosticStateStore
    {
        public DiagnosticState State { get; set; } = DiagnosticState.Empty;

        public Task<DiagnosticState> LoadAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(State);

        public Task SaveAsync(DiagnosticState state, CancellationToken cancellationToken = default)
        {
            State = state;
            return Task.CompletedTask;
        }
    }
}
