using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace BrowserGuard.Network.WebRtc;

/// <summary>
/// Minimal HTTP server for the WebRTC harness. A dedicated <see cref="TcpListener"/> is used
/// instead of HttpListener because the latter may require a URL reservation on Windows.
/// </summary>
internal sealed class WebRtcHarnessServer : IAsyncDisposable
{
    private const int MaxHeadBytes = 16 * 1024;
    private const int MaxBodyBytes = 128 * 1024;

    private readonly TcpListener _listener;
    private readonly string _runPath = "/" + Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
    private readonly Func<IPEndPoint, IPEndPoint, bool>? _ownsConnection;
    private readonly CancellationTokenSource _cts = new();
    private readonly TaskCompletionSource<string> _report =
        new(TaskCreationOptions.RunContinuationsAsynchronously);
    private Task? _acceptLoop;

    private WebRtcHarnessServer(TcpListener listener, Func<IPEndPoint, IPEndPoint, bool>? ownsConnection)
    {
        _listener = listener;
        _ownsConnection = ownsConnection;
    }

    public static WebRtcHarnessServer Start(Func<IPEndPoint, IPEndPoint, bool>? ownsConnection)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var server = new WebRtcHarnessServer(listener, ownsConnection);
        server._acceptLoop = server.AcceptLoopAsync();
        return server;
    }

    public Uri PageUri => new($"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}{_runPath}/page.html");

    /// <summary>Returns the raw report body or null when the browser did not report in time.</summary>
    public async Task<string?> WaitForReportAsync(TimeSpan timeout, CancellationToken cancellationToken)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(timeout);
        try
        {
            return await _report.Task.WaitAsync(timeoutCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return null;
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _cts.CancelAsync().ConfigureAwait(false);
        _listener.Stop();
        if (_acceptLoop is not null)
        {
            try
            {
                await _acceptLoop.ConfigureAwait(false);
            }
            catch (Exception)
            {
                // Shutdown only.
            }
        }

        _cts.Dispose();
    }

    private async Task AcceptLoopAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false);
            }
            catch (Exception)
            {
                break;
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
                client.NoDelay = true;
                using var stream = client.GetStream();
                var head = await ReadHeadAsync(stream, _cts.Token).ConfigureAwait(false);
                if (head is null)
                {
                    return;
                }

                var lines = head.Split("\r\n", StringSplitOptions.None);
                var requestLine = lines[0].Split(' ');
                var method = requestLine[0];
                var path = requestLine.Length > 1 ? requestLine[1] : "/";
                var contentLength = ReadContentLength(lines);

                if (method == "POST" && path == _runPath + "/report")
                {
                    if (_ownsConnection is not null &&
                        (client.Client.LocalEndPoint is not IPEndPoint server ||
                         client.Client.RemoteEndPoint is not IPEndPoint peer || !_ownsConnection(server, peer)))
                    {
                        await RespondAsync(stream, "403 Forbidden", "text/plain", "forbidden", _cts.Token)
                            .ConfigureAwait(false);
                        return;
                    }

                    if (contentLength <= 0 || contentLength > MaxBodyBytes)
                    {
                        await RespondAsync(stream, "413 Payload Too Large", "text/plain", "too large", _cts.Token)
                            .ConfigureAwait(false);
                        return;
                    }

                    var body = await ReadBodyAsync(stream, contentLength, _cts.Token).ConfigureAwait(false);
                    if (body is not null)
                    {
                        _report.TrySetResult(body);
                    }
                    await RespondAsync(stream, "200 OK", "text/plain", "ok", _cts.Token).ConfigureAwait(false);
                    return;
                }

                if (method == "GET" && path == _runPath + "/page.html")
                {
                    await RespondAsync(stream, "200 OK", "text/html; charset=utf-8", WebRtcHarnessPage.Html, _cts.Token)
                        .ConfigureAwait(false);
                    return;
                }

                await RespondAsync(stream, "404 Not Found", "text/plain", "not found", _cts.Token)
                    .ConfigureAwait(false);
            }
            catch (Exception)
            {
                // A diagnostic probe must never crash the app because of a socket race.
            }
        }
    }

    private static int ReadContentLength(IReadOnlyList<string> headerLines)
    {
        foreach (var line in headerLines)
        {
            if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase) &&
                int.TryParse(line["Content-Length:".Length..].Trim(), out var value))
            {
                return value;
            }
        }

        return 0;
    }

    private static async Task<string?> ReadHeadAsync(NetworkStream stream, CancellationToken cancellationToken)
    {
        var buffer = new List<byte>(512);
        var one = new byte[1];
        while (buffer.Count < MaxHeadBytes)
        {
            var read = await stream.ReadAsync(one, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                return null;
            }

            buffer.Add(one[0]);
            if (buffer.Count >= 4 &&
                buffer[^1] == (byte)'\n' &&
                buffer[^2] == (byte)'\r' &&
                buffer[^3] == (byte)'\n' &&
                buffer[^4] == (byte)'\r')
            {
                break;
            }
        }

        return Encoding.ASCII.GetString(buffer.ToArray());
    }

    private static async Task<string?> ReadBodyAsync(
        NetworkStream stream,
        int length,
        CancellationToken cancellationToken)
    {
        var body = new byte[length];
        var offset = 0;
        while (offset < length)
        {
            var read = await stream.ReadAsync(body.AsMemory(offset, length - offset), cancellationToken)
                .ConfigureAwait(false);
            if (read == 0)
            {
                return null;
            }

            offset += read;
        }

        return Encoding.UTF8.GetString(body);
    }

    private static async Task RespondAsync(
        NetworkStream stream,
        string status,
        string contentType,
        string body,
        CancellationToken cancellationToken)
    {
        var response = $"HTTP/1.1 {status}\r\nContent-Type: {contentType}\r\n" +
                       $"Content-Length: {Encoding.UTF8.GetByteCount(body)}\r\n" +
                       "Cache-Control: no-store\r\nConnection: close\r\n\r\n" + body;
        await stream.WriteAsync(Encoding.UTF8.GetBytes(response), cancellationToken).ConfigureAwait(false);
    }
}
