using System.Net;
using System.Net.Sockets;
using System.Text;
using BrowserGuard.Core.Models;
using BrowserGuard.Network;
using Microsoft.Extensions.Logging.Abstractions;

namespace BrowserGuard.UnitTests;

/// <summary>
/// Wire-format tests for the upstream SOCKS5 client. A missing domain-length byte only shows
/// up with a real proxy, so the exact request bytes are asserted here.
/// </summary>
public sealed class UpstreamWireFormatTests
{
    [Fact]
    public async Task DomainConnectRequest_ContainsRfc1928LengthByte()
    {
        await using var proxy = new RecordingSocks5Proxy();
        var probe = new ProxyProbe(NullLogger<ProxyProbe>.Instance);

        await probe.ProbeAsync(
            new ProxySettings { Host = "127.0.0.1", Port = proxy.Port },
            null);

        var request = proxy.LastConnectRequest;
        Assert.NotNull(request);

        const string host = "claude.ai";
        // Full request: VER, CMD, RSV, ATYP, length, name, port.
        Assert.Equal(0x05, request![0]);
        Assert.Equal(0x01, request[1]);
        Assert.Equal(0x03, request[3]);
        Assert.Equal((byte)host.Length, request[4]);
        Assert.Equal(host, Encoding.ASCII.GetString(request, 5, host.Length));
        Assert.Equal(443, (request[5 + host.Length] << 8) | request[6 + host.Length]);
    }

    /// <summary>Accepts the handshake, records the CONNECT request and refuses the tunnel.</summary>
    private sealed class RecordingSocks5Proxy : IAsyncDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;

        public RecordingSocks5Proxy()
        {
            _listener.Start();
            _loop = AcceptAsync();
        }

        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        public byte[]? LastConnectRequest { get; private set; }

        private async Task AcceptAsync()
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

                _ = HandleAsync(client);
            }
        }

        private async Task HandleAsync(TcpClient client)
        {
            using (client)
            {
                try
                {
                    var stream = client.GetStream();
                    var greeting = new byte[2];
                    await ReadExactAsync(stream, greeting);
                    var methods = new byte[greeting[1]];
                    await ReadExactAsync(stream, methods);
                    await stream.WriteAsync(new byte[] { 0x05, 0x00 });

                    var header = new byte[4];
                    await ReadExactAsync(stream, header);
                    var atyp = header[3];

                    var address = new List<byte>(header);
                    switch (atyp)
                    {
                        case 0x01:
                            await ReadIntoAsync(stream, address, 4 + 2);
                            break;
                        case 0x03:
                            var length = new byte[1];
                            await ReadExactAsync(stream, length);
                            address.Add(length[0]);
                            await ReadIntoAsync(stream, address, length[0] + 2);
                            break;
                        case 0x04:
                            await ReadIntoAsync(stream, address, 16 + 2);
                            break;
                        default:
                            return;
                    }

                    LastConnectRequest = address.ToArray();
                    await stream.WriteAsync(new byte[] { 0x05, 0x07, 0, 1, 0, 0, 0, 0, 0, 0 });
                }
                catch (Exception)
                {
                    // Test double only.
                }
            }        }

        private static async Task ReadIntoAsync(Stream stream, List<byte> target, int count)
        {
            var buffer = new byte[count];
            await ReadExactAsync(stream, buffer);
            target.AddRange(buffer);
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

        public async ValueTask DisposeAsync()
        {
            await _cts.CancelAsync();
            _listener.Stop();
            try
            {
                await _loop;
            }
            catch (Exception)
            {
                // Shutdown only.
            }

            _cts.Dispose();
        }
    }
}
