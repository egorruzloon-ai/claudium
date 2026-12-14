using System.Net;
using System.Net.Sockets;
using System.Text;
using BrowserGuard.Network.Navigation;
using Microsoft.Extensions.Logging.Abstractions;

namespace BrowserGuard.UnitTests;

public sealed class NavigationGuardTests
{
    [Fact]
    public async Task PacAllowsOfficialHostsAndBlocksOthers()
    {
        await using var guard = new NavigationGuard(NullLogger<NavigationGuard>.Instance, (_, _) => true);
        await guard.StartAsync(relayPort: 54321);

        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, guard.PacPort);
        using var stream = client.GetStream();
        var request = "GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        await stream.WriteAsync(Encoding.ASCII.GetBytes(request));
        using var reader = new StreamReader(stream, Encoding.UTF8);
        var response = await reader.ReadToEndAsync();

        Assert.Contains("SOCKS5 127.0.0.1:54321", response);
        Assert.Contains("'claude.ai'", response);
        Assert.Contains("'accounts.google.com'", response);
        Assert.Contains($"PROXY 127.0.0.1:{guard.BlockPort}", response);
    }

    [Fact]
    public async Task BlockProxyRefusesOwnedSockets()
    {
        await using var guard = new NavigationGuard(NullLogger<NavigationGuard>.Instance, (_, _) => true);
        await guard.StartAsync(relayPort: 1);

        using var client = new TcpClient();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await client.ConnectAsync(IPAddress.Loopback, guard.BlockPort, deadline.Token);
        using var stream = client.GetStream();
        var request = "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
        await stream.WriteAsync(Encoding.ASCII.GetBytes(request), deadline.Token);
        using var reader = new StreamReader(stream, Encoding.ASCII);

        Assert.StartsWith("HTTP/1.1 403", await reader.ReadLineAsync(deadline.Token));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ListenersRejectUnownedSocketsBeforeReading(bool pac)
    {
        await using var guard = new NavigationGuard(NullLogger<NavigationGuard>.Instance, (_, _) => false);
        await guard.StartAsync(relayPort: 1);

        using var client = new TcpClient();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        await client.ConnectAsync(IPAddress.Loopback, pac ? guard.PacPort : guard.BlockPort, deadline.Token);

        Assert.Equal(0, await client.GetStream().ReadAsync(new byte[1], deadline.Token));
    }

    [Fact]
    public async Task PacRemainsAvailableWhileBlockProxySlotsAreBusy()
    {
        var accepted = 0;
        var blockSlotsOccupied = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var guard = new NavigationGuard(NullLogger<NavigationGuard>.Instance, (_, _) =>
        {
            if (Interlocked.Increment(ref accepted) == 32)
            {
                blockSlotsOccupied.SetResult();
            }

            return true;
        });
        await guard.StartAsync(relayPort: 1);

        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        var clients = new List<TcpClient>();
        try
        {
            for (var index = 0; index < 32; index++)
            {
                var client = new TcpClient();
                clients.Add(client);
                await client.ConnectAsync(IPAddress.Loopback, guard.BlockPort, deadline.Token);
            }

            await blockSlotsOccupied.Task.WaitAsync(deadline.Token);
            using var pac = new TcpClient();
            await pac.ConnectAsync(IPAddress.Loopback, guard.PacPort, deadline.Token);
            using var stream = pac.GetStream();
            await stream.WriteAsync("GET /proxy.pac HTTP/1.1\r\nHost: localhost\r\n\r\n"u8.ToArray(), deadline.Token);
            using var reader = new StreamReader(stream);
            Assert.StartsWith("HTTP/1.1 200", await reader.ReadLineAsync(deadline.Token));
        }
        finally
        {
            foreach (var client in clients)
            {
                client.Dispose();
            }
        }
    }

    [Fact]
    public async Task PacRejectsOversizedHeaders()
    {
        await using var guard = new NavigationGuard(NullLogger<NavigationGuard>.Instance, (_, _) => true);
        await guard.StartAsync(relayPort: 1);

        using var client = new TcpClient();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await client.ConnectAsync(IPAddress.Loopback, guard.PacPort, deadline.Token);
        using var stream = client.GetStream();
        var headers = "GET /proxy.pac HTTP/1.1\r\nX-Large: " + new string('a', 8192);
        await stream.WriteAsync(Encoding.ASCII.GetBytes(headers), deadline.Token);
        var buffer = new byte[1];
        // Closing with unread bytes may send EOF or reset depending on the socket stack.
        var error = await Record.ExceptionAsync(async () =>
            Assert.Equal(0, await stream.ReadAsync(buffer, deadline.Token)));
        if (error is not null)
        {
            var reset = Assert.IsType<IOException>(error);
            Assert.Equal(SocketError.ConnectionReset, Assert.IsType<SocketException>(reset.InnerException).SocketErrorCode);
        }
    }
}
