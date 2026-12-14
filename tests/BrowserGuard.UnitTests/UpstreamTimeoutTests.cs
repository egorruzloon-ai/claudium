using System.Net;
using System.Net.Sockets;
using System.Text;
using BrowserGuard.Core.Models;
using BrowserGuard.Network.Upstream;
using Microsoft.Extensions.Logging.Abstractions;

namespace BrowserGuard.UnitTests;

public sealed class UpstreamTimeoutTests
{
    [Fact]
    public async Task HttpProxy407_ReportsCredentials()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        _ = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            using var stream = client.GetStream();
            var buffer = new byte[4096];
            _ = await stream.ReadAsync(buffer);
            await stream.WriteAsync(Encoding.ASCII.GetBytes(
                "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Agent: test\r\n\r\n"));
        });

        var settings = new ProxySettings
        {
            Host = "127.0.0.1",
            Port = port,
            Protocol = ProxyProtocol.Http,
            Username = "user",
        };

        var connector = UpstreamConnectorFactory.Create(settings, "wrong", NullLogger.Instance);
        var ex = await Assert.ThrowsAsync<ProxyException>(() =>
            connector.ConnectAsync("example.com", 443, CancellationToken.None));
        Assert.Contains("логин или пароль", ex.Message);
        listener.Stop();
    }
}
