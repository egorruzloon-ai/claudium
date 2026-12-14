using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using BrowserGuard.Core.Policy;
using Microsoft.Extensions.Logging;

namespace BrowserGuard.Network.Navigation;

/// <summary>Serves the workspace PAC and refuses connections to destinations outside the allowlist.</summary>
public sealed class NavigationGuard : IAsyncDisposable
{
    private readonly ILogger<NavigationGuard> _logger;
    private readonly Func<IPEndPoint, IPEndPoint, bool> _ownsConnection;
    private readonly SemaphoreSlim _pacSlots = new(32, 32);
    private readonly SemaphoreSlim _blockSlots = new(32, 32);
    private readonly ConcurrentDictionary<TcpClient, Task> _clients = new();
    private TcpListener? _pacListener;
    private TcpListener? _blockListener;
    private CancellationTokenSource? _lifetime;
    private Task? _pacLoop;
    private Task? _blockLoop;
    private int _relayPort;

    public NavigationGuard(ILogger<NavigationGuard> logger, Func<IPEndPoint, IPEndPoint, bool> ownsConnection)
    {
        _logger = logger;
        _ownsConnection = ownsConnection;
    }

    public int PacPort { get; private set; }

    public int BlockPort { get; private set; }

    public string? PacUrl => _pacListener is null ? null : $"http://127.0.0.1:{PacPort}/proxy.pac";

    public Task StartAsync(int relayPort, CancellationToken cancellationToken = default)
    {
        if (_pacListener is not null)
        {
            throw new InvalidOperationException("Защита навигации уже запущена.");
        }

        cancellationToken.ThrowIfCancellationRequested();
        var pac = new TcpListener(IPAddress.Loopback, 0);
        var block = new TcpListener(IPAddress.Loopback, 0);
        try
        {
            pac.Start(32);
            block.Start(32);
        }
        catch
        {
            pac.Stop();
            block.Stop();
            throw;
        }

        _relayPort = relayPort;
        PacPort = ((IPEndPoint)pac.LocalEndpoint).Port;
        BlockPort = ((IPEndPoint)block.LocalEndpoint).Port;
        _pacListener = pac;
        _blockListener = block;

        _lifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _pacLoop = AcceptAsync(_pacListener, ServePacAsync, _pacSlots, _lifetime.Token);
        _blockLoop = AcceptAsync(_blockListener, HandleBlockedAsync, _blockSlots, _lifetime.Token);

        _logger.LogInformation(
            "Защита навигации запущена: PAC 127.0.0.1:{Pac}, блокирующий прокси 127.0.0.1:{Block}.",
            PacPort,
            BlockPort);
        return Task.CompletedTask;
    }

    private async Task AcceptAsync(TcpListener listener, Func<TcpClient, CancellationToken, Task> handle,
        SemaphoreSlim slots, CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException)
            {
                break;
            }

            try
            {
                if (client.Client.LocalEndPoint is not IPEndPoint server ||
                    client.Client.RemoteEndPoint is not IPEndPoint peer ||
                    !_ownsConnection(server, peer))
                {
                    client.Dispose();
                    continue;
                }
            }
            catch (Exception ex)
            {
                client.Dispose();
                _logger.LogWarning(ex, "Не удалось проверить владельца локального подключения.");
                continue;
            }

            if (!slots.Wait(0))
            {
                client.Dispose();
                continue;
            }

            var task = HandleAsync(client, handle, cancellationToken);
            _clients[client] = task;
            _ = ForgetClientAsync(client, task, slots);
        }
    }

    private async Task HandleAsync(TcpClient client, Func<TcpClient, CancellationToken, Task> handle,
        CancellationToken lifetime)
    {
        using (client)
        using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(lifetime))
        {
            deadline.CancelAfter(TimeSpan.FromSeconds(5));
            try
            {
                await handle(client, deadline.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException)
            {
                // Incomplete or expired request.
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Ошибка локальной защиты навигации.");
            }
        }
    }

    private async Task ForgetClientAsync(TcpClient client, Task task, SemaphoreSlim slots)
    {
        await task.ConfigureAwait(false);
        _clients.TryRemove(client, out _);
        slots.Release();
    }

    private static async Task<string?> ReadRequestLineAsync(Stream stream, CancellationToken cancellationToken)
    {
        var buffer = new byte[8192];
        var length = 0;
        while (length < buffer.Length)
        {
            var count = await stream.ReadAsync(buffer.AsMemory(length), cancellationToken).ConfigureAwait(false);
            if (count == 0)
            {
                return null;
            }

            length += count;
            if (buffer.AsSpan(0, length).IndexOf("\r\n\r\n"u8) >= 0)
            {
                var end = buffer.AsSpan(0, length).IndexOf("\r\n"u8);
                return Encoding.ASCII.GetString(buffer, 0, end);
            }
        }

        return null;
    }

    private async Task ServePacAsync(TcpClient client, CancellationToken cancellationToken)
    {
        using var stream = client.GetStream();
        var requestLine = await ReadRequestLineAsync(stream, cancellationToken).ConfigureAwait(false);
        if (requestLine is null)
        {
            return;
        }

        var isPac = requestLine.StartsWith("GET /proxy.pac HTTP/", StringComparison.Ordinal);
        var body = isPac ? BuildPacScript() : "not found";
        var status = isPac ? "200 OK" : "404 Not Found";
        var bytes = Encoding.UTF8.GetBytes(body);
        var header = $"HTTP/1.1 {status}\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: {bytes.Length}\r\nConnection: close\r\n\r\n";
        await stream.WriteAsync(Encoding.ASCII.GetBytes(header), cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
    }

    private string BuildPacScript()
    {
        var allowed = string.Join(",", AllowedHostSuffixes.Select(s => "'" + s + "'"));
        return $$"""
function FindProxyForURL(url, host) {
  host = host.toLowerCase();
  var allowed = [{{allowed}}];
  for (var i = 0; i < allowed.length; i++) {
    if (host === allowed[i] || host.slice(-(allowed[i].length + 1)) === '.' + allowed[i]) {
      return 'SOCKS5 127.0.0.1:{{_relayPort}}';
    }
  }
  return 'PROXY 127.0.0.1:{{BlockPort}}';
}
""";
    }

    private async Task HandleBlockedAsync(TcpClient client, CancellationToken cancellationToken)
    {
        using var stream = client.GetStream();
        var requestLine = await ReadRequestLineAsync(stream, cancellationToken).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(requestLine))
        {
            return;
        }

        var parts = requestLine.Split(' ');
        if (parts.Length < 3)
        {
            return;
        }

        var method = parts[0];
        if (string.Equals(method, "CONNECT", StringComparison.OrdinalIgnoreCase))
        {
            var response = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            await stream.WriteAsync(Encoding.ASCII.GetBytes(response), cancellationToken).ConfigureAwait(false);
        }
        else
        {
            const string body = "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Claudium</title></head>" +
                                "<body style=\"font-family:Segoe UI;background:#191919;color:#F5F0E8;padding:32px\">" +
                                "<h1>Внешняя ссылка заблокирована</h1>" +
                                "<p>Откройте ссылку в системном браузере, если доверяете её источнику.</p></body></html>";
            var bytes = Encoding.UTF8.GetBytes(body);
            var header = $"HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {bytes.Length}\r\nConnection: close\r\n\r\n";
            await stream.WriteAsync(Encoding.ASCII.GetBytes(header), cancellationToken).ConfigureAwait(false);
            await stream.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_lifetime is not null)
        {
            await _lifetime.CancelAsync().ConfigureAwait(false);
        }

        _pacListener?.Stop();
        _blockListener?.Stop();
        if (_pacLoop is not null)
        {
            try
            {
                await _pacLoop.ConfigureAwait(false);
            }
            catch (Exception)
            {
                // Shutdown.
            }
        }

        if (_blockLoop is not null)
        {
            try
            {
                await _blockLoop.ConfigureAwait(false);
            }
            catch (Exception)
            {
                // Shutdown.
            }
        }

        await Task.WhenAll(_clients.Values).ConfigureAwait(false);
        _lifetime?.Dispose();
        _lifetime = null;
        _pacListener = null;
        _blockListener = null;
        _pacLoop = null;
        _blockLoop = null;
    }

    internal static bool IsAllowedHost(string host)
    {
        if (host.Length > 253 || host.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('.' or '-')) ||
            Uri.CheckHostName(host) != UriHostNameType.Dns)
        {
            return false;
        }

        return AllowedHostSuffixes.Any(suffix =>
            host.Equals(suffix, StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith('.' + suffix, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Hosts that may load inside the workspace. Official Claude/Anthropic and the hosts
    /// required by the Google sign-in flow. Everything else is blocked before any connection.
    /// </summary>
    public static IReadOnlyList<string> AllowedHostSuffixes { get; } =
    [
        "claude.ai",
        "accounts.google.com",
        "accounts.youtube.com",
        "myaccount.google.com",
        "gstatic.com",
        "googleusercontent.com",
        "googleapis.com",
        "google.com",
        "hcaptcha.com",
        "cloudflare.com",
        "claudeusercontent.com",
        "anthropic.com",
        // Chromium's own component/update endpoints: blocking them only produces
        // false "external link" prompts (observed on Windows: edgedl.me.gvt1.com).
        "gvt1.com",
        "gvt2.com",
        "update.googleapis.com",
        "clients2.google.com",
        "safebrowsing.googleapis.com",
        "content-autofill.googleapis.com",
        "connectivitycheck.gstatic.com",
    ];
}
