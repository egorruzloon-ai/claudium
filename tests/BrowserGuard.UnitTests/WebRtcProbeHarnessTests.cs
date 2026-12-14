using BrowserGuard.Core.Abstractions;
using BrowserGuard.Core.Models;
using BrowserGuard.Network.WebRtc;
using Microsoft.Extensions.Logging.Abstractions;

namespace BrowserGuard.UnitTests;

/// <summary>
/// End-to-end test of the WebRTC harness using a fake "browser" script: it proves that
/// the local server, the JSON contract and the candidate analysis work together.
/// </summary>
public sealed class WebRtcProbeHarnessTests
{
    private const string Candidate = "candidate:5 1 udp 1677729535 198.51.100.9 6001 typ srflx raddr 0.0.0.0 rport 0";

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task CompletedReportClassifiesObservedCandidates(bool withCandidate)
    {
        if (OperatingSystem.IsWindows())
        {
            return; // The fake browser uses bash /dev/tcp.
        }

        var body = withCandidate
            ? $$"""{"status":"complete","candidates":["{{Candidate}}"]}"""
            : """{"status":"complete","candidates":[]}""";
        var script = CreateFakeBrowser(body);
        try
        {
            var probe = new WebRtcProbe(new FakeRelay(), NullLogger<WebRtcProbe>.Instance);
            var result = await probe.ProbeAsync(
                new ProxySettings { Host = "127.0.0.1", Port = 1 }, null, script, "203.0.113.7");

            Assert.True(result.Ran);
            Assert.Equal(withCandidate, result.LeakDetected);
            Assert.Contains(withCandidate ? "198.51.100.9" : "не наблюдались", result.Details);
        }
        finally
        {
            File.Delete(script);
        }
    }

    [Theory]
    [InlineData("""{"status":"timeout","candidates":[]}""")]
    [InlineData("""{"status":"error","candidates":[]}""")]
    [InlineData("""{"candidates":[]}""")]
    [InlineData("""{"status":"complete"}""")]
    [InlineData("""{"status":"complete","candidates":null}""")]
    [InlineData("""{"status":"complete","candidates":[42]}""")]
    [InlineData("""{"status":"complete","candidates":["malformed"]}""")]
    [InlineData("[]")]
    public async Task IncompleteOrMalformedReportDoesNotPass(string body)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        var script = CreateFakeBrowser(body);
        try
        {
            var probe = new WebRtcProbe(new FakeRelay(), NullLogger<WebRtcProbe>.Instance);
            var result = await probe.ProbeAsync(
                new ProxySettings { Host = "127.0.0.1", Port = 1 }, null, script, "203.0.113.7");

            Assert.False(result.Ran);
            Assert.NotNull(result.Error);
        }
        finally
        {
            File.Delete(script);
        }
    }

    [Theory]
    [InlineData(true, System.Net.HttpStatusCode.NotFound)]
    [InlineData(false, System.Net.HttpStatusCode.Forbidden)]
    public async Task HarnessRejectsReportOutsideCurrentRun(bool differentRun, System.Net.HttpStatusCode expected)
    {
        await using var harness = WebRtcHarnessServer.Start((_, _) => false);
        await using var otherRun = WebRtcHarnessServer.Start(ownsConnection: null);
        using var client = new HttpClient(new HttpClientHandler { UseProxy = false });
        var page = differentRun ? otherRun.PageUri : harness.PageUri;
        var report = new UriBuilder(new Uri(page, "report")) { Port = harness.PageUri.Port }.Uri;
        using var request = new HttpRequestMessage(HttpMethod.Post, report)
        {
            Content = new StringContent("""{"status":"complete","candidates":[]}"""),
            Headers = { ExpectContinue = true },
        };
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal(expected, response.StatusCode);
    }

    private static string CreateFakeBrowser(string body)
    {
        if (OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("The fake browser uses a Unix shell script.");
        }

        var path = Path.Combine(Path.GetTempPath(), "bg-fake-browser-" + Guid.NewGuid().ToString("N") + ".sh");
        var script = $$"""
            #!/usr/bin/env bash
            url=""
            for a in "$@"; do
              if [[ "$a" == http://* ]]; then url="$a"; fi
            done
            rest="${url#http://127.0.0.1:}"
            port="${rest%%/*}"
            run_path="/${rest#*/}"
            report_path="${run_path%/page.html}/report"
            body='{{body}}'
            exec 3<>/dev/tcp/127.0.0.1/$port
            printf 'POST %s HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s' "$report_path" "${#body}" "$body" >&3
            IFS= read -r status <&3
            """;
        File.WriteAllText(path, script.ReplaceLineEndings("\n"));
        File.SetUnixFileMode(
            path,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        return path;
    }

    private sealed class FakeRelay : IProxyRelay
    {
        public bool IsRunning => false;

        public RelayEndpoint? Endpoint => null;

        public Task<RelayEndpoint> StartAsync(
            ProxySettings upstream,
            string? password,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(new RelayEndpoint { Host = "127.0.0.1", Port = 1 });

        public Task StopAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
