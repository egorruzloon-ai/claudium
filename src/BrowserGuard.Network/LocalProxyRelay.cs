using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using BrowserGuard.Core.Abstractions;
using BrowserGuard.Core.Models;
using BrowserGuard.Network.Upstream;
using BrowserGuard.Network.Navigation;
using Microsoft.Extensions.Logging;

namespace BrowserGuard.Network;

/// <summary>
/// Loopback-only SOCKS5 relay that checks Windows job membership before opening an authenticated
/// upstream tunnel on behalf of Chromium.
/// Chromium cannot send SOCKS5 credentials itself, hence this component.
/// </summary>
public sealed class LocalProxyRelay : IProxyRelay, IRelayBrowserLauncher
{
    private const byte Version = 0x05;
    private const byte MethodNoAuth = 0x00;
    private const byte CommandConnect = 0x01;
    private const int MaxConcurrentConnections = 256;
    private static readonly Meter RelayMeter = new("Claudium.Relay");
    private static readonly Histogram<double> OwnershipDuration =
        RelayMeter.CreateHistogram<double>("claudium.relay.connection_owner.duration", "ms");

    private static readonly Histogram<double> TunnelDuration =
        RelayMeter.CreateHistogram<double>("claudium.relay.tunnel_open.duration", "ms");

    private readonly ILogger<LocalProxyRelay> _logger;
    private readonly SemaphoreSlim _slots = new(MaxConcurrentConnections, MaxConcurrentConnections);
    private readonly ConcurrentDictionary<TcpClient, Task> _clients = new();
    private readonly SemaphoreSlim _lifecycle = new(1, 1);
    private readonly object _jobGate = new();
    private readonly Func<TcpClient, bool> _authorizeClient;

    private TcpListener? _listener;
    private CancellationTokenSource? _lifetime;
    private Task? _acceptLoop;
    private IUpstreamConnector? _upstream;
    private WindowsRelayJob? _job;

    public LocalProxyRelay(ILogger<LocalProxyRelay> logger)
    {
        _logger = logger;
        _authorizeClient = IsBrowserClient;
    }

    internal LocalProxyRelay(ILogger<LocalProxyRelay> logger, Func<TcpClient, bool> authorize)
    {
        _logger = logger;
        _authorizeClient = authorize;
    }

    public bool IsRunning => _listener is not null;

    public RelayEndpoint? Endpoint { get; private set; }

    public async Task<RelayEndpoint> StartAsync(
        ProxySettings upstream,
        string? password,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(upstream);
        await _lifecycle.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (IsRunning)
            {
                throw new InvalidOperationException("Локальный ретранслятор уже запущен.");
            }

            _upstream = UpstreamConnectorFactory.Create(upstream, password, _logger);
            var listener = new TcpListener(IPAddress.Loopback, 0);
            try
            {
                if (OperatingSystem.IsWindows())
                {
                    lock (_jobGate)
                    {
                        _job = new WindowsRelayJob();
                    }
                }

                listener.Start(backlog: 128);
            }
            catch
            {
                listener.Stop();
                DisposeJob();
                _upstream = null;
                throw;
            }

            _lifetime = new CancellationTokenSource();
            var endpoint = new RelayEndpoint
            {
                Host = IPAddress.Loopback.ToString(),
                Port = ((IPEndPoint)listener.LocalEndpoint).Port,
            };
            _listener = listener;
            Endpoint = endpoint;
            _acceptLoop = AcceptLoopAsync(listener, _lifetime.Token);
            _logger.LogInformation("Локальный ретранслятор запущен на {Endpoint}", endpoint.ToProxyServerString());
            return endpoint;
        }
        finally
        {
            _lifecycle.Release();
        }
    }

    public async Task<Process> StartRelayedBrowserAsync(
        ProcessStartInfo start, Func<int, CancellationToken, Task> confirmIsolation, CancellationToken cancellationToken = default)
    {
        await _lifecycle.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!OperatingSystem.IsWindows() || _job is null || !IsRunning)
            {
                throw new ProxyException("Не удалось привязать Chromium к локальному ретранслятору.");
            }

            return await _job.StartAsync(start, confirmIsolation, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _lifecycle.Release();
        }
    }

    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        await _lifecycle.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_listener is null || _lifetime is null || _acceptLoop is null)
            {
                return;
            }

            await _lifetime.CancelAsync().ConfigureAwait(false);
            _listener.Stop();
            await _acceptLoop.ConfigureAwait(false);
            foreach (var client in _clients.Keys)
            {
                client.Dispose();
            }

            await Task.WhenAll(_clients.Values).ConfigureAwait(false);
            _listener = null;
            Endpoint = null;
            _acceptLoop = null;
            _lifetime.Dispose();
            _lifetime = null;
            _upstream = null;
            DisposeJob();
            _logger.LogInformation("Локальный ретранслятор остановлен.");
        }
        finally
        {
            _lifecycle.Release();
        }
    }

    private void DisposeJob()
    {
        if (OperatingSystem.IsWindows())
        {
            lock (_jobGate)
            {
                _job?.Dispose();
                _job = null;
            }
        }
    }

    public async ValueTask DisposeAsync() => await StopAsync().ConfigureAwait(false);

    private async Task AcceptLoopAsync(TcpListener listener, CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException ex)
            {
                _logger.LogWarning(ex, "Ошибка при ожидании подключения к ретранслятору.");
                continue;
            }

            if (!_slots.Wait(0))
            {
                client.Dispose();
                continue;
            }

            var task = HandleClientAsync(client, cancellationToken);
            _clients[client] = task;
            _ = ForgetClientAsync(client, task);
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken lifetime)
    {
        using var handshakeTimeout = CancellationTokenSource.CreateLinkedTokenSource(lifetime);
        handshakeTimeout.CancelAfter(TimeSpan.FromSeconds(30));
        var token = handshakeTimeout.Token;

        try
        {
            using (client)
            {
                if (!_authorizeClient(client))
                {
                    return;
                }

                var stream = client.GetStream();
                if (!await ReadGreetingAsync(stream, token).ConfigureAwait(false))
                {
                    return;
                }

                var (host, port) = await ReadConnectRequestAsync(stream, token).ConfigureAwait(false);
                if (port is not (80 or 443) || !NavigationGuard.IsAllowedHost(host))
                {
                    await WriteReplyAsync(stream, 0x02, token).ConfigureAwait(false);
                    return;
                }

                var upstream = _upstream ?? throw new ProxyException("Ретранслятор не настроен.");

                Stream tunnel;
                var opening = Stopwatch.GetTimestamp();
                var opened = false;
                try
                {
                    tunnel = await upstream.ConnectAsync(host, port, token).ConfigureAwait(false);
                    opened = true;
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    await WriteReplyAsync(stream, 0x05, token).ConfigureAwait(false);
                    _logger.LogWarning("Внешний прокси не открыл туннель к {Host}:{Port}: {Reason}", host, port, ex.Message);
                    return;
                }

                finally
                {
                    TunnelDuration.Record(Stopwatch.GetElapsedTime(opening).TotalMilliseconds,
                        new KeyValuePair<string, object?>("opened", opened));
                }

                await using (tunnel.ConfigureAwait(false))
                {
                    await WriteReplyAsync(stream, 0x00, token).ConfigureAwait(false);
                    await PumpAsync(stream, tunnel, lifetime).ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Shutdown or timeout.
        }
        catch (ProxyException ex)
        {
            _logger.LogDebug("Клиент ретранслятора отменён: {Reason}", ex.Message);
        }
        catch (IOException ex)
        {
            _logger.LogDebug(ex, "Обрыв соединения через ретранслятор.");
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Непредвиденная ошибка ретранслятора.");
        }
    }

    private async Task ForgetClientAsync(TcpClient client, Task task)
    {
        await task.ConfigureAwait(false);
        _clients.TryRemove(client, out _);
        _slots.Release();
    }

    private bool IsBrowserClient(TcpClient client) =>
        client.Client.LocalEndPoint is IPEndPoint server && client.Client.RemoteEndPoint is IPEndPoint peer &&
        OwnsBrowserConnection(server, peer);

    public bool OwnsBrowserConnection(IPEndPoint server, IPEndPoint peer)
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        WindowsRelayJob? job;
        lock (_jobGate)
        {
            job = _job;
        }

        if (job is null)
        {
            return false;
        }

        var started = Stopwatch.GetTimestamp();
        var (processId, reason) = WindowsRelayJob.FindConnectionOwner(server, peer);
        var authorized = false;
        if (processId != 0)
        {
            lock (_jobGate)
            {
                authorized = ReferenceEquals(job, _job) && job.OwnsProcess(processId);
            }

            reason = authorized ? "authorized" : "outside_job";
        }

        OwnershipDuration.Record(Stopwatch.GetElapsedTime(started).TotalMilliseconds,
            new KeyValuePair<string, object?>("result", reason));
        return authorized;
    }

    public bool? HasActiveBrowserProcesses()
    {
        lock (_jobGate)
        {
            return OperatingSystem.IsWindows() ? _job?.HasActiveProcesses() : null;
        }
    }

    public Task WaitForBrowserJobExitAsync(CancellationToken cancellationToken)
    {
        lock (_jobGate)
        {
            return OperatingSystem.IsWindows() && _job is { } job
                ? job.WaitForEmptyAsync(cancellationToken)
                : throw new InvalidOperationException("Отсутствует объект задания Chromium.");
        }
    }

    public async Task TerminateBrowserJobAsync(CancellationToken cancellationToken)
    {
        await _lifecycle.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!OperatingSystem.IsWindows() || _job is not { } job)
            {
                throw new InvalidOperationException("Отсутствует объект задания Chromium.");
            }

            job.Terminate();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            await job.WaitForEmptyAsync(timeout.Token).ConfigureAwait(false);
        }
        finally
        {
            _lifecycle.Release();
        }
    }

    public bool OwnsBrowserProcess(int processId)
    {
        lock (_jobGate)
        {
            return OperatingSystem.IsWindows() && _job?.OwnsProcess(processId) == true;
        }
    }

    /// <summary>Reads the client greeting and always answers "no authentication".</summary>
    private static async Task<bool> ReadGreetingAsync(NetworkStream stream, CancellationToken cancellationToken)
    {
        var header = new byte[2];
        await ReadExactAsync(stream, header, cancellationToken).ConfigureAwait(false);
        if (header[0] != Version)
        {
            return false;
        }

        var methods = new byte[header[1]];
        if (methods.Length > 0)
        {
            await ReadExactAsync(stream, methods, cancellationToken).ConfigureAwait(false);
        }

        if (!methods.Contains(MethodNoAuth))
        {
            await stream.WriteAsync(new byte[] { Version, 0xFF }, cancellationToken).ConfigureAwait(false);
            return false;
        }

        await stream.WriteAsync(new byte[] { Version, MethodNoAuth }, cancellationToken).ConfigureAwait(false);
        return true;
    }

    private static async Task<(string Host, int Port)> ReadConnectRequestAsync(
        NetworkStream stream,
        CancellationToken cancellationToken)
    {
        var header = new byte[4];
        await ReadExactAsync(stream, header, cancellationToken).ConfigureAwait(false);
        if (header[0] != Version || header[1] != CommandConnect)
        {
            await WriteReplyAsync(stream, 0x07, cancellationToken).ConfigureAwait(false);
            throw new ProxyException("Поддерживается только команда CONNECT.");
        }

        string host;
        switch (header[3])
        {
            case 0x01:
            {
                var address = new byte[4];
                await ReadExactAsync(stream, address, cancellationToken).ConfigureAwait(false);
                host = new IPAddress(address).ToString();
                break;
            }

            case 0x04:
            {
                var address = new byte[16];
                await ReadExactAsync(stream, address, cancellationToken).ConfigureAwait(false);
                host = new IPAddress(address).ToString();
                break;
            }

            case 0x03:
            {
                var length = new byte[1];
                await ReadExactAsync(stream, length, cancellationToken).ConfigureAwait(false);
                var name = new byte[length[0]];
                await ReadExactAsync(stream, name, cancellationToken).ConfigureAwait(false);
                host = Encoding.ASCII.GetString(name);
                break;
            }

            default:
                await WriteReplyAsync(stream, 0x08, cancellationToken).ConfigureAwait(false);
                throw new ProxyException("Неизвестный тип адреса SOCKS5.");
        }

        var portBytes = new byte[2];
        await ReadExactAsync(stream, portBytes, cancellationToken).ConfigureAwait(false);
        var port = BinaryPrimitives.ReadUInt16BigEndian(portBytes);
        if (port == 0)
        {
            await WriteReplyAsync(stream, 0x01, cancellationToken).ConfigureAwait(false);
            throw new ProxyException("Порт назначения не задан.");
        }

        return (host, port);
    }

    private static Task WriteReplyAsync(NetworkStream stream, byte code, CancellationToken cancellationToken) =>
        stream.WriteAsync(
            new byte[] { Version, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0 },
            cancellationToken).AsTask();

    private static async Task ReadExactAsync(NetworkStream stream, Memory<byte> buffer, CancellationToken cancellationToken)
    {
        var read = 0;
        while (read < buffer.Length)
        {
            var chunk = await stream.ReadAsync(buffer[read..], cancellationToken).ConfigureAwait(false);
            if (chunk == 0)
            {
                throw new ProxyException("Клиент закрыл соединение.");
            }

            read += chunk;
        }
    }

    /// <summary>Copies both directions; when one side ends, the other is given a short grace period.</summary>
    private static async Task PumpAsync(Stream client, Stream upstream, CancellationToken cancellationToken)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var clientToUpstream = CopyAsync(client, upstream, cts.Token);
        var upstreamToClient = CopyAsync(upstream, client, cts.Token);

        await Task.WhenAny(clientToUpstream, upstreamToClient).ConfigureAwait(false);

        try
        {
            await Task.WhenAll(clientToUpstream, upstreamToClient)
                .WaitAsync(TimeSpan.FromSeconds(10), cancellationToken).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            // One direction stayed open; closing both is the safe choice.
        }
        finally
        {
            await cts.CancelAsync().ConfigureAwait(false);
        }
    }

    private static async Task CopyAsync(Stream source, Stream destination, CancellationToken cancellationToken)
    {
        var buffer = new byte[32 * 1024];
        try
        {
            while (true)
            {
                var read = await source.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    return;
                }

                await destination.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                await destination.FlushAsync(cancellationToken).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
        {
            // Normal termination path for a closed tunnel.
        }
    }
}
