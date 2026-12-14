using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using BrowserGuard.Core.Models;
using BrowserGuard.Network;
using Microsoft.Extensions.Logging.Abstractions;

namespace BrowserGuard.UnitTests;

/// <summary>
/// End-to-end tests over real loopback sockets: relay -> SOCKS5 upstream -> echo server.
/// These run on Linux and Windows, and exercise the same code path used in production.
/// </summary>
public sealed class LocalProxyRelayTests
{
    [Fact]
    public async Task Relay_TunnelsTrafficThroughAuthenticatingUpstream()
    {
        await using var echo = new EchoServer();
        await using var upstream = new FakeSocks5Proxy("relay-user", "relay-pass", echo.Port);
        await using var relay = new LocalProxyRelay(NullLogger<LocalProxyRelay>.Instance, _ => true);

        var endpoint = await relay.StartAsync(
            new ProxySettings { Host = "127.0.0.1", Port = upstream.Port, Protocol = ProxyProtocol.Socks5, Username = "relay-user" },
            "relay-pass");

        var response = await Socks5TestClient.PingAsync(endpoint.Port, "claude.ai", 443, "ping-through-relay");

        Assert.Equal("ping-through-relay", response);
        Assert.True(relay.IsRunning);
        Assert.Equal(IPAddress.Loopback.ToString(), endpoint.Host);
    }

    [Fact]
    public async Task Relay_ReturnsFailureWhenUpstreamRejectsPassword()
    {
        await using var upstream = new FakeSocks5Proxy("relay-user", "correct-password");
        await using var relay = new LocalProxyRelay(NullLogger<LocalProxyRelay>.Instance, _ => true);

        var endpoint = await relay.StartAsync(
            new ProxySettings { Host = "127.0.0.1", Port = upstream.Port, Protocol = ProxyProtocol.Socks5, Username = "relay-user" },
            "wrong-password");

        var reply = await Socks5TestClient.ConnectRawAsync(endpoint.Port, "claude.ai", 443);

        Assert.Equal(0x05, reply);
    }

    [Theory]
    [InlineData("example.com", 443)]
    [InlineData("claude.ai.example.com", 443)]
    [InlineData("127.0.0.1", 443)]
    [InlineData("claude.ai", 8443)]
    public async Task Relay_DeniesTargetsOutsideWorkspacePolicy(string host, int port)
    {
        await using var relay = new LocalProxyRelay(NullLogger<LocalProxyRelay>.Instance, _ => true);
        using var upstream = new TcpListener(IPAddress.Loopback, 0);
        upstream.Start();
        var endpoint = await relay.StartAsync(
            new ProxySettings { Host = "127.0.0.1", Port = ((IPEndPoint)upstream.LocalEndpoint).Port }, null);

        Assert.Equal(0x02, await Socks5TestClient.ConnectRawAsync(endpoint.Port, host, port));
        Assert.False(upstream.Pending());
    }

    [Fact]
    public async Task Relay_DropsClientsWithoutBrowserAuthorization()
    {
        await using var relay = new LocalProxyRelay(NullLogger<LocalProxyRelay>.Instance);
        using var upstream = new TcpListener(IPAddress.Loopback, 0);
        upstream.Start();
        var endpoint = await relay.StartAsync(
            new ProxySettings { Host = "127.0.0.1", Port = ((IPEndPoint)upstream.LocalEndpoint).Port }, null);

        using var client = new TcpClient();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await client.ConnectAsync(IPAddress.Loopback, endpoint.Port, deadline.Token);
        Assert.Equal(0, await client.GetStream().ReadAsync(new byte[1], deadline.Token));
        Assert.False(upstream.Pending());
    }

    [Fact]
    public async Task StopAsync_ReleasesThePortAndStopsAccepting()
    {
        await using var upstream = new FakeSocks5Proxy(null, null);
        var relay = new LocalProxyRelay(NullLogger<LocalProxyRelay>.Instance, _ => true);

        var endpoint = await relay.StartAsync(
            new ProxySettings { Host = "127.0.0.1", Port = upstream.Port },
            null);

        await relay.StopAsync();

        Assert.False(relay.IsRunning);
        Assert.Null(relay.Endpoint);
        await Assert.ThrowsAnyAsync<SocketException>(() => Socks5TestClient.ConnectRawAsync(endpoint.Port, "example.com", 443));
        await relay.DisposeAsync();
    }
}

internal sealed class EchoServer : IAsyncDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _cts = new();

    public EchoServer()
    {
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _ = RunAsync();
    }

    public int Port { get; }

    private async Task RunAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(_cts.Token);
            }
            catch (Exception)
            {
                return;
            }

            _ = Task.Run(async () =>
            {
                using (client)
                {
                    var buffer = new byte[4096];
                    var stream = client.GetStream();
                    while (true)
                    {
                        var read = await stream.ReadAsync(buffer, _cts.Token);
                        if (read == 0)
                        {
                            return;
                        }

                        await stream.WriteAsync(buffer.AsMemory(0, read), _cts.Token);
                        await stream.FlushAsync(_cts.Token);
                    }
                }
            });
        }
    }

    public ValueTask DisposeAsync()
    {
        _cts.Cancel();
        _listener.Stop();
        _cts.Dispose();
        return ValueTask.CompletedTask;
    }
}

/// <summary>Minimal SOCKS5 server with optional RFC 1929 authentication, used as the "real" upstream.</summary>
internal sealed class FakeSocks5Proxy : IAsyncDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _cts = new();
    private readonly string? _username;
    private readonly string? _password;
    private readonly int _echoPort;

    public FakeSocks5Proxy(string? username, string? password, int echoPort = 0)
    {
        _username = username;
        _password = password;
        _echoPort = echoPort;
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _ = RunAsync();
    }

    public int Port { get; }

    private async Task RunAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(_cts.Token);
            }
            catch (Exception)
            {
                return;
            }

            _ = Task.Run(() => HandleAsync(client, _cts.Token));
        }
    }

    private async Task HandleAsync(TcpClient client, CancellationToken cancellationToken)
    {
        using (client)
        {
            var stream = client.GetStream();
            var header = new byte[2];
            await ReadExactAsync(stream, header, cancellationToken);
            var methods = new byte[header[1]];
            await ReadExactAsync(stream, methods, cancellationToken);

            if (_username is null)
            {
                await stream.WriteAsync(new byte[] { 0x05, 0x00 }, cancellationToken);
            }
            else
            {
                if (!methods.Contains((byte)0x02))
                {
                    await stream.WriteAsync(new byte[] { 0x05, 0xFF }, cancellationToken);
                    return;
                }

                await stream.WriteAsync(new byte[] { 0x05, 0x02 }, cancellationToken);

                var authHeader = new byte[2];
                await ReadExactAsync(stream, authHeader, cancellationToken);
                var user = new byte[authHeader[1]];
                await ReadExactAsync(stream, user, cancellationToken);
                var passLength = new byte[1];
                await ReadExactAsync(stream, passLength, cancellationToken);
                var pass = new byte[passLength[0]];
                await ReadExactAsync(stream, pass, cancellationToken);

                var ok = Encoding.UTF8.GetString(user) == _username &&
                         Encoding.UTF8.GetString(pass) == _password;

                await stream.WriteAsync(new byte[] { 0x01, (byte)(ok ? 0x00 : 0x01) }, cancellationToken);
                if (!ok)
                {
                    return;
                }
            }

            var request = new byte[4];
            await ReadExactAsync(stream, request, cancellationToken);

            string host;
            switch (request[3])
            {
                case 0x01:
                {
                    var raw = new byte[4];
                    await ReadExactAsync(stream, raw, cancellationToken);
                    host = new IPAddress(raw).ToString();
                    break;
                }

                case 0x03:
                {
                    var length = new byte[1];
                    await ReadExactAsync(stream, length, cancellationToken);
                    var name = new byte[length[0]];
                    await ReadExactAsync(stream, name, cancellationToken);
                    host = Encoding.ASCII.GetString(name);
                    break;
                }

                default:
                    await stream.WriteAsync(new byte[] { 0x05, 0x08, 0, 1, 0, 0, 0, 0, 0, 0 }, cancellationToken);
                    return;
            }

            var portBytes = new byte[2];
            await ReadExactAsync(stream, portBytes, cancellationToken);
            var port = BinaryPrimitives.ReadUInt16BigEndian(portBytes);

            using var target = new TcpClient();
            try
            {
                if (host != "claude.ai" || port != 443 || _echoPort == 0)
                {
                    throw new IOException("Unexpected fake proxy destination.");
                }

                await target.ConnectAsync(IPAddress.Loopback, _echoPort, cancellationToken);
            }
            catch (Exception)
            {
                await stream.WriteAsync(new byte[] { 0x05, 0x05, 0, 1, 0, 0, 0, 0, 0, 0 }, cancellationToken);
                return;
            }

            await stream.WriteAsync(new byte[] { 0x05, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 }, cancellationToken);

            var targetStream = target.GetStream();
            var clientToTarget = PumpAsync(stream, targetStream, cancellationToken);
            var targetToClient = PumpAsync(targetStream, stream, cancellationToken);
            await Task.WhenAny(clientToTarget, targetToClient);
        }
    }

    private static async Task PumpAsync(Stream source, Stream destination, CancellationToken cancellationToken)
    {
        var buffer = new byte[8192];
        try
        {
            while (true)
            {
                var read = await source.ReadAsync(buffer, cancellationToken);
                if (read == 0)
                {
                    return;
                }

                await destination.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
                await destination.FlushAsync(cancellationToken);
            }
        }
        catch (Exception)
        {
            // Closed tunnel.
        }
    }

    private static async Task ReadExactAsync(Stream stream, Memory<byte> buffer, CancellationToken cancellationToken)
    {
        var read = 0;
        while (read < buffer.Length)
        {
            var chunk = await stream.ReadAsync(buffer[read..], cancellationToken);
            if (chunk == 0)
            {
                throw new IOException("Unexpected end of stream.");
            }

            read += chunk;
        }
    }

    public ValueTask DisposeAsync()
    {
        _cts.Cancel();
        _listener.Stop();
        _cts.Dispose();
        return ValueTask.CompletedTask;
    }
}

internal static class Socks5TestClient
{
    public static async Task<string> PingAsync(int relayPort, string host, int port, string payload)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, relayPort);
        var stream = client.GetStream();

        await NegociateAsync(stream);
        var reply = await SendConnectAsync(stream, host, port);
        Assert.Equal(0x00, reply);

        var bytes = Encoding.UTF8.GetBytes(payload);
        await stream.WriteAsync(bytes);
        await stream.FlushAsync();

        var response = new byte[bytes.Length];
        var read = 0;
        while (read < response.Length)
        {
            var chunk = await stream.ReadAsync(response.AsMemory(read));
            if (chunk == 0)
            {
                break;
            }

            read += chunk;
        }

        return Encoding.UTF8.GetString(response, 0, read);
    }

    public static async Task<byte> ConnectRawAsync(int relayPort, string host, int port)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, relayPort);
        var stream = client.GetStream();

        await NegociateAsync(stream);
        return await SendConnectAsync(stream, host, port);
    }

    private static async Task NegociateAsync(NetworkStream stream)
    {
        await stream.WriteAsync(new byte[] { 0x05, 0x01, 0x00 });
        var response = new byte[2];
        await ReadExactAsync(stream, response);
        Assert.Equal(0x05, response[0]);
        Assert.Equal(0x00, response[1]);
    }

    private static async Task<byte> SendConnectAsync(NetworkStream stream, string host, int port)
    {
        var hostBytes = Encoding.ASCII.GetBytes(host);
        var request = new byte[4 + 1 + hostBytes.Length + 2];
        request[0] = 0x05;
        request[1] = 0x01;
        request[2] = 0x00;
        request[3] = 0x03;
        request[4] = (byte)hostBytes.Length;
        hostBytes.CopyTo(request, 5);
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(5 + hostBytes.Length), (ushort)port);

        await stream.WriteAsync(request);
        await stream.FlushAsync();

        var header = new byte[4];
        await ReadExactAsync(stream, header);
        var variableLength = header[3] switch
        {
            0x01 => 4,
            0x04 => 16,
            _ => 0,
        };

        if (header[3] == 0x03)
        {
            var length = new byte[1];
            await ReadExactAsync(stream, length);
            variableLength = length[0];
        }

        var rest = new byte[variableLength + 2];
        await ReadExactAsync(stream, rest);
        return header[1];
    }

    private static async Task ReadExactAsync(Stream stream, Memory<byte> buffer)
    {
        var read = 0;
        while (read < buffer.Length)
        {
            var chunk = await stream.ReadAsync(buffer[read..]);
            if (chunk == 0)
            {
                throw new IOException("Unexpected end of stream.");
            }

            read += chunk;
        }
    }
}
