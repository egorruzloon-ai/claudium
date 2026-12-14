using System.Net;
using System.Net.Sockets;
using System.Text;
using BrowserGuard.Core.Models;
using BrowserGuard.Network.Upstream;
using Microsoft.Extensions.Logging.Abstractions;

namespace BrowserGuard.UnitTests;

public sealed class HttpUpstreamAuthTests
{
    [Fact]
    public async Task HttpProxyWithBasicAuth_ConnectsAndSendsCredentials()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var received = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);

        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            using var stream = client.GetStream();
            var buffer = new byte[4096];
            var read = await stream.ReadAsync(buffer);
            var request = Encoding.ASCII.GetString(buffer, 0, read);
            received.TrySetResult(request);
            await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n"));
            await Task.Delay(3000);
        });

        var settings = new ProxySettings
        {
            Host = "127.0.0.1",
            Port = port,
            Protocol = ProxyProtocol.Http,
            Username = "user",
        };

        var connector = UpstreamConnectorFactory.Create(
            settings, "pass", NullLogger.Instance);
        await using var tunnel = await connector.ConnectAsync("example.com", 443, CancellationToken.None);

        var request = await received.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Contains("CONNECT example.com:443 HTTP/1.1", request);
        var expected = Convert.ToBase64String(Encoding.UTF8.GetBytes("user:pass"));
        Assert.Contains($"Proxy-Authorization: Basic {expected}", request);
        await serverTask;
        listener.Stop();
    }
    [Fact]
    public async Task ConnectReadsHeadersAndEarlyTunnelBytesInOneTransportRead()
    {
        using var stream = new CountingStream("HTTP/1.1 200 OK\r\nProxy-Agent: test\r\n\r\nfirst bytes"u8.ToArray());

        var (status, prefix) = await HttpConnectUpstreamConnector.ReadResponseAsync(stream, CancellationToken.None);

        Assert.Equal("HTTP/1.1 200 OK", status);
        Assert.Equal("first bytes"u8.ToArray(), prefix);
        Assert.Equal(1, stream.Reads);
    }

    [Fact]
    public async Task ConnectKeepsEarlyTunnelBytesWhenTheClientWritesFirst()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var connector = UpstreamConnectorFactory.Create(
            new ProxySettings { Host = "127.0.0.1", Port = port, Protocol = ProxyProtocol.Http },
            null, NullLogger.Instance);
        var connecting = connector.ConnectAsync("example.com", 443, deadline.Token);

        using var peer = await listener.AcceptTcpClientAsync(deadline.Token);
        using var server = peer.GetStream();
        using var request = new StreamReader(server, Encoding.ASCII, leaveOpen: true);
        while (await request.ReadLineAsync(deadline.Token) is { Length: > 0 })
        {
        }

        await server.WriteAsync("HTTP/1.1 200 OK\r\nProxy-Agent: test\r"u8.ToArray(), deadline.Token);
        await server.WriteAsync("\n\r\nhello"u8.ToArray(), deadline.Token);
        await using var tunnel = await connecting;
        await tunnel.WriteAsync("world"u8.ToArray(), deadline.Token);
        var received = new byte[5];
        await server.ReadExactlyAsync(received, deadline.Token);
        Assert.Equal("world"u8.ToArray(), received);
        await tunnel.ReadExactlyAsync(received, deadline.Token);
        Assert.Equal("hello"u8.ToArray(), received);
    }

    [Fact]
    public async Task ConnectBoundsTheWholeHeaderBlock()
    {
        var line = "X-Padding: " + new string('a', 1024) + "\r\n";
        var response = "HTTP/1.1 200 OK\r\n" + string.Concat(Enumerable.Repeat(line, 33)) + "\r\n";
        using var stream = new MemoryStream(Encoding.ASCII.GetBytes(response));

        await Assert.ThrowsAsync<ProxyException>(() =>
            HttpConnectUpstreamConnector.ReadResponseAsync(stream, CancellationToken.None));
    }

    private sealed class CountingStream(byte[] content) : MemoryStream(content)
    {
        public int Reads { get; private set; }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Reads++;
            return base.ReadAsync(buffer, cancellationToken);
        }
    }

    [Theory]
    [InlineData("HTTP/1.1 403 Refused 200")]
    [InlineData("HTTP/1.1 2000 Invalid")]
    [InlineData("NotHTTP 200 Invalid")]
    public async Task ConnectRejectsInvalidOrUnsuccessfulStatus(string status)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var connector = UpstreamConnectorFactory.Create(
            new ProxySettings { Host = "127.0.0.1", Port = port, Protocol = ProxyProtocol.Http },
            null, NullLogger.Instance);
        var attempt = connector.ConnectAsync("claude.ai", 443, deadline.Token);

        using var peer = await listener.AcceptTcpClientAsync(deadline.Token);
        using var stream = peer.GetStream();
        using var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
        while (await reader.ReadLineAsync(deadline.Token) is { Length: > 0 })
        {
        }

        await stream.WriteAsync(Encoding.ASCII.GetBytes(status + "\r\n\r\n"), deadline.Token);
        await Assert.ThrowsAsync<ProxyException>(() => attempt);
    }

    [Theory]
    [InlineData("claude.ai bad")]
    [InlineData("claude.ai\t")]
    [InlineData("claude.ai/")]
    public async Task ConnectValidatesAuthorityBeforeContactingUpstream(string destination)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var connector = UpstreamConnectorFactory.Create(
            new ProxySettings
            {
                Host = "127.0.0.1",
                Port = ((IPEndPoint)listener.LocalEndpoint).Port,
                Protocol = ProxyProtocol.Http,
            },
            null, NullLogger.Instance);

        await Assert.ThrowsAsync<ProxyException>(() => connector.ConnectAsync(destination, 443, deadline.Token));
        Assert.False(listener.Pending());
    }
}
