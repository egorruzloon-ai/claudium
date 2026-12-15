using System.Net;
using System.Net.Sockets;
using System.Text;
using BrowserGuard.Core.Models;
using BrowserGuard.Network;

namespace BrowserGuard.UnitTests;

public sealed class ProxyProtocolDetectorTests
{
    [Theory]
    [InlineData(true, null, ProxyProtocol.Socks5)]
    [InlineData(false, "407 Proxy Authentication Required", ProxyProtocol.Http)]
    [InlineData(false, "200 Connection established", ProxyProtocol.Http)]
    [InlineData(false, "405 Method Not Allowed", null)]
    public async Task DetectAsync_UsesWireResponseWithoutSendingCredentials(
        bool supportsSocks, string? httpResponse, ProxyProtocol? expected)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var server = Task.WhenAll(Enumerable.Range(0, 3).Select(_ => RespondAsync(listener, timeout.Token)));

        var protocol = await ProxyProtocolDetector.DetectAsync(
            IPAddress.Loopback.ToString(), ((IPEndPoint)listener.LocalEndpoint).Port, timeout.Token);

        await server;
        Assert.Equal(expected, protocol);

        async Task RespondAsync(TcpListener serverListener, CancellationToken cancellationToken)
        {
            using var client = await serverListener.AcceptTcpClientAsync(cancellationToken);
            await using var stream = client.GetStream();
            var firstByte = new byte[1];
            await stream.ReadExactlyAsync(firstByte, cancellationToken);
            if (firstByte[0] == 5 && supportsSocks)
            {
                var methods = new byte[3];
                await stream.ReadExactlyAsync(methods, cancellationToken);
                Assert.Equal(new byte[] { 2, 0, 2 }, methods);
                await stream.WriteAsync(new byte[] { 5, 2 }, cancellationToken);
                Assert.Equal(0, await stream.ReadAsync(firstByte, cancellationToken));
            }
            else if (firstByte[0] == 'C' && httpResponse is not null)
            {
                using var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
                Assert.Equal("ONNECT claude.ai:443 HTTP/1.1", await reader.ReadLineAsync(cancellationToken));
                Assert.Equal("Host: claude.ai:443", await reader.ReadLineAsync(cancellationToken));
                Assert.Equal("Proxy-Connection: Keep-Alive", await reader.ReadLineAsync(cancellationToken));
                Assert.Equal(string.Empty, await reader.ReadLineAsync(cancellationToken));
                var headers = Encoding.ASCII.GetBytes($"HTTP/1.1 {httpResponse}\r\n\r\n");
                await stream.WriteAsync(headers, cancellationToken);
            }
        }
    }

    [Fact]
    public async Task DetectAsync_PropagatesCallerCancellation()
    {
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            ProxyProtocolDetector.DetectAsync(IPAddress.Loopback.ToString(), 1080, cancellation.Token));
    }
}
