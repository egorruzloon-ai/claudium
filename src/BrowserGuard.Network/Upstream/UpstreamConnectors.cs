using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using BrowserGuard.Core.Models;
using Microsoft.Extensions.Logging;

namespace BrowserGuard.Network.Upstream;

internal interface IUpstreamConnector
{
    /// <summary>Dials the upstream proxy and opens a tunnel to <paramref name="host"/>:<paramref name="port"/>.</summary>
    Task<Stream> ConnectAsync(string host, int port, CancellationToken cancellationToken);
}

internal static class UpstreamConnectorFactory
{
    public static IUpstreamConnector Create(ProxySettings settings, string? password, ILogger logger) =>
        settings.Protocol switch
        {
            ProxyProtocol.Socks5 => new Socks5UpstreamConnector(settings, password, logger),
            ProxyProtocol.Https => new HttpConnectUpstreamConnector(settings, password, logger),
            ProxyProtocol.Http => new HttpConnectUpstreamConnector(settings, password, logger),
            _ => throw new NotSupportedException($"Протокол {settings.Protocol} не поддерживается."),
        };
}

internal sealed class Socks5UpstreamConnector : IUpstreamConnector
{
    private const byte Version = 0x05;
    private const byte MethodNoAuth = 0x00;
    private const byte MethodUserPass = 0x02;
    private const byte MethodNoneAcceptable = 0xFF;
    private const byte CommandConnect = 0x01;
    private const byte AddressDomain = 0x03;
    private const byte AddressIpv4 = 0x01;
    private const byte AddressIpv6 = 0x04;

    private readonly ProxySettings _settings;
    private readonly string? _password;
    private readonly ILogger _logger;

    public Socks5UpstreamConnector(ProxySettings settings, string? password, ILogger logger)
    {
        _settings = settings;
        _password = password;
        _logger = logger;
    }

    public async Task<Stream> ConnectAsync(string host, int port, CancellationToken cancellationToken)
    {
        var tcp = new TcpClient { NoDelay = true };
        try
        {
            await tcp.ConnectAsync(_settings.Host, _settings.Port, cancellationToken).ConfigureAwait(false);
            var stream = tcp.GetStream();

            await NegotiateAsync(stream, cancellationToken).ConfigureAwait(false);
            await RequestConnectAsync(stream, host, port, cancellationToken).ConfigureAwait(false);

            return stream;
        }
        catch
        {
            tcp.Dispose();
            throw;
        }
    }

    internal static async Task<bool> IsSocks5Async(NetworkStream stream, CancellationToken cancellationToken)
    {
        var method = await SelectMethodAsync(stream, offerPassword: true, cancellationToken).ConfigureAwait(false);
        return method is MethodNoAuth or MethodUserPass or MethodNoneAcceptable;
    }

    private static async Task<byte> SelectMethodAsync(
        NetworkStream stream, bool offerPassword, CancellationToken cancellationToken)
    {
        byte[] greeting = offerPassword
            ? [Version, 0x02, MethodNoAuth, MethodUserPass]
            : [Version, 0x01, MethodNoAuth];

        await stream.WriteAsync(greeting, cancellationToken).ConfigureAwait(false);

        var response = new byte[2];
        await ReadExactAsync(stream, response, cancellationToken).ConfigureAwait(false);

        if (response[0] != Version)
        {
            throw new ProxyException("Прокси вернул некорректный ответ SOCKS5.");
        }

        return response[1];
    }

    private async Task NegotiateAsync(NetworkStream stream, CancellationToken cancellationToken)
    {
        var wantsAuth = !string.IsNullOrEmpty(_settings.Username);
        switch (await SelectMethodAsync(stream, wantsAuth, cancellationToken).ConfigureAwait(false))
        {
            case MethodNoAuth:
                return;

            case MethodUserPass when wantsAuth:
                await AuthenticateAsync(stream, cancellationToken).ConfigureAwait(false);
                return;

            case MethodNoneAcceptable:
                throw new ProxyException(
                    "Прокси отклонил предложенные способы авторизации. Проверьте логин и пароль.");

            default:
                throw new ProxyException("Прокси выбрал неподдерживаемый способ авторизации.");
        }
    }

    private async Task AuthenticateAsync(NetworkStream stream, CancellationToken cancellationToken)
    {
        var user = Encoding.UTF8.GetBytes(_settings.Username ?? string.Empty);
        var pass = Encoding.UTF8.GetBytes(_password ?? string.Empty);
        if (user.Length > 255 || pass.Length > 255)
        {
            throw new ProxyException("Логин или пароль прокси слишком длинные.");
        }

        var request = new byte[3 + user.Length + pass.Length];
        request[0] = 0x01;
        request[1] = (byte)user.Length;
        user.CopyTo(request.AsSpan(2));
        request[2 + user.Length] = (byte)pass.Length;
        pass.CopyTo(request.AsSpan(3 + user.Length));

        try
        {
            await stream.WriteAsync(request, cancellationToken).ConfigureAwait(false);
            var response = new byte[2];
            await ReadExactAsync(stream, response, cancellationToken).ConfigureAwait(false);
            if (response[1] != 0x00)
            {
                throw new ProxyException("Прокси отклонил логин или пароль.");
            }
        }
        finally
        {
            Array.Clear(request);
            Array.Clear(pass);
        }
    }

    private async Task RequestConnectAsync(NetworkStream stream, string host, int port, CancellationToken cancellationToken)
    {
        var address = BuildAddress(host);
        var request = new byte[3 + address.Length + 2];
        request[0] = Version;
        request[1] = CommandConnect;
        request[2] = 0x00;
        address.CopyTo(request.AsSpan(3));
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(3 + address.Length), (ushort)port);

        await stream.WriteAsync(request, cancellationToken).ConfigureAwait(false);

        var header = new byte[4];
        await ReadExactAsync(stream, header, cancellationToken).ConfigureAwait(false);
        if (header[0] != Version)
        {
            throw new ProxyException("Прокси вернул некорректный ответ SOCKS5.");
        }

        if (header[1] != 0x00)
        {
            throw new ProxyException(DescribeReply(header[1]));
        }

        var addressLength = header[3] switch
        {
            AddressIpv4 => 4,
            AddressIpv6 => 16,
            AddressDomain => await ReadDomainLengthAsync(stream, cancellationToken).ConfigureAwait(false),
            _ => throw new ProxyException("Прокси вернул неизвестный тип адреса."),
        };

        var remainder = new byte[addressLength + 2];
        await ReadExactAsync(stream, remainder, cancellationToken).ConfigureAwait(false);
    }

    private static async Task<int> ReadDomainLengthAsync(NetworkStream stream, CancellationToken cancellationToken)
    {
        var length = new byte[1];
        await ReadExactAsync(stream, length, cancellationToken).ConfigureAwait(false);
        return length[0];
    }

    private static byte[] BuildAddress(string host)
    {
        if (IPAddress.TryParse(host, out var ip))
        {
            var bytes = ip.GetAddressBytes();
            var family = ip.AddressFamily == AddressFamily.InterNetworkV6 ? AddressIpv6 : AddressIpv4;
            var buffer = new byte[1 + bytes.Length];
            buffer[0] = family;
            bytes.CopyTo(buffer.AsSpan(1));
            return buffer;
        }

        // Domain name: DNS resolution is delegated to the proxy on purpose.
        // RFC 1928: ATYP=0x03, then one length byte, then the name.
        var name = Encoding.ASCII.GetBytes(host);
        if (name.Length is 0 or > 255)
        {
            throw new ProxyException("Некорректное имя узла для CONNECT.");
        }

        var result = new byte[2 + name.Length];
        result[0] = AddressDomain;
        result[1] = (byte)name.Length;
        name.CopyTo(result.AsSpan(2));
        return result;
    }

    private static async Task ReadExactAsync(NetworkStream stream, Memory<byte> buffer, CancellationToken cancellationToken)
    {
        var read = 0;
        while (read < buffer.Length)
        {
            var chunk = await stream.ReadAsync(buffer[read..], cancellationToken).ConfigureAwait(false);
            if (chunk == 0)
            {
                throw new ProxyException("Прокси закрыл соединение до завершения обмена.");
            }

            read += chunk;
        }
    }

    private static string DescribeReply(byte code) => code switch
    {
        0x01 => "Общая ошибка прокси.",
        0x02 => "Прокси запрещает подключение (правило).",
        0x03 => "Сеть недоступна через прокси.",
        0x04 => "Узел недоступен через прокси.",
        0x05 => "Прокси отклонил подключение к узлу.",
        0x06 => "Истёк срок ожидания прокси.",
        0x07 => "Команда не поддерживается прокси.",
        0x08 => "Тип адреса не поддерживается прокси.",
        _ => $"Прокси вернул ошибку 0x{code:X2}.",
    };
}

internal sealed class HttpConnectUpstreamConnector : IUpstreamConnector
{
    private readonly ProxySettings _settings;
    private readonly string? _password;
    private readonly ILogger _logger;

    public HttpConnectUpstreamConnector(ProxySettings settings, string? password, ILogger logger)
    {
        _settings = settings;
        _password = password;
        _logger = logger;
    }

    public async Task<Stream> ConnectAsync(string host, int port, CancellationToken cancellationToken)
    {
        if (!IsValidHttpTarget(host) || port is < 1 or > 65535)
        {
            throw new ProxyException("Некорректный адрес HTTP-туннеля.");
        }

        var tcp = new TcpClient { NoDelay = true };
        Stream? transport = null;
        try
        {
            await tcp.ConnectAsync(_settings.Host, _settings.Port, cancellationToken).ConfigureAwait(false);
            transport = tcp.GetStream();

            if (_settings.Protocol == ProxyProtocol.Https)
            {
                var ssl = new SslStream(transport, leaveInnerStreamOpen: false);
                transport = ssl;
                await ssl.AuthenticateAsClientAsync(
                    new SslClientAuthenticationOptions { TargetHost = _settings.Host },
                    cancellationToken).ConfigureAwait(false);
            }

            var target = IPAddress.TryParse(host, out var address)
                ? new IPEndPoint(address, port).ToString()
                : $"{host}:{port}";
            var (status, prefix) = await ExchangeConnectAsync(transport, target, _settings.Username, _password,
                cancellationToken).ConfigureAwait(false);

            // Any 2xx response establishes a CONNECT tunnel (RFC 9110).
            if (status[0] != '2')
            {
                throw new ProxyException(status == "407"
                    ? "Прокси отклонил логин или пароль."
                    : $"Прокси отклонил HTTP-туннель (статус {status}).");
            }

            return prefix.Length == 0 ? transport : new PrefixedTunnelStream(transport, prefix);
        }
        catch
        {
            if (transport is not null)
            {
                await transport.DisposeAsync().ConfigureAwait(false);
            }
            else
            {
                tcp.Dispose();
            }

            throw;
        }
    }

    internal static async Task<(string Status, byte[] Prefix)> ExchangeConnectAsync(
        Stream transport, string target, string? username, string? password, CancellationToken cancellationToken)
    {
        var request = new StringBuilder()
            .Append("CONNECT ").Append(target).Append(" HTTP/1.1\r\n")
            .Append("Host: ").Append(target).Append("\r\n");

        if (!string.IsNullOrEmpty(username))
        {
            var raw = Encoding.UTF8.GetBytes($"{username}:{password}");
            try
            {
                request.Append("Proxy-Authorization: Basic ")
                    .Append(Convert.ToBase64String(raw))
                    .Append("\r\n");
            }
            finally
            {
                Array.Clear(raw);
            }
        }

        request.Append("Proxy-Connection: Keep-Alive\r\n\r\n");
        var requestBytes = Encoding.ASCII.GetBytes(request.ToString());
        await transport.WriteAsync(requestBytes, cancellationToken).ConfigureAwait(false);
        await transport.FlushAsync(cancellationToken).ConfigureAwait(false);

        var (statusLine, prefix) = await ReadResponseAsync(transport, cancellationToken).ConfigureAwait(false);
        var fields = statusLine.Split(' ', 3);
        if (fields.Length < 2 || fields[0] is not ("HTTP/1.0" or "HTTP/1.1") ||
            fields[1].Length != 3 || !fields[1].All(char.IsAsciiDigit))
        {
            throw new ProxyException("Прокси вернул некорректный HTTP-статус.");
        }

        return (fields[1], prefix);
    }

    private static bool IsValidHttpTarget(string host)
    {
        if (IPAddress.TryParse(host, out var address))
        {
            return address.AddressFamily == AddressFamily.InterNetwork || address.ScopeId == 0;
        }

        return host.Length <= 253 &&
            host.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-') &&
            Uri.CheckHostName(host) == UriHostNameType.Dns;
    }

    internal static async Task<(string Status, byte[] Prefix)> ReadResponseAsync(
        Stream stream, CancellationToken cancellationToken)
    {
        const int maxHeaderBytes = 32 * 1024;
        const int maxLineBytes = 8192;
        var buffer = ArrayPool<byte>.Shared.Rent(maxHeaderBytes);
        try
        {
            string? status = null;
            var length = 0;
            var scan = 0;
            var lineStart = 0;
            var headerCount = 0;
            while (length < maxHeaderBytes)
            {
                var count = await stream.ReadAsync(buffer.AsMemory(length, maxHeaderBytes - length), cancellationToken)
                    .ConfigureAwait(false);
                if (count == 0)
                {
                    throw new ProxyException("Прокси закрыл соединение до конца заголовков.");
                }

                length += count;
                while (scan < length)
                {
                    if (scan - lineStart >= maxLineBytes)
                    {
                        throw new ProxyException("Строка заголовка прокси слишком длинная.");
                    }

                    if (buffer[scan++] != (byte)'\n')
                    {
                        continue;
                    }

                    var end = scan - 1;
                    if (end > lineStart && buffer[end - 1] == (byte)'\r')
                    {
                        end--;
                    }

                    if (status is null)
                    {
                        status = Encoding.ASCII.GetString(buffer, lineStart, end - lineStart);
                    }
                    else if (end == lineStart)
                    {
                        return (status, buffer.AsSpan(scan, length - scan).ToArray());
                    }
                    else if (++headerCount >= 200)
                    {
                        throw new ProxyException("Прокси вернул слишком много заголовков.");
                    }

                    lineStart = scan;
                }
            }

            throw new ProxyException("Прокси вернул слишком большой блок заголовков.");
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }

    private sealed class PrefixedTunnelStream(Stream transport, byte[] prefix) : Stream
    {
        private int _offset;

        public override bool CanRead => transport.CanRead;
        public override bool CanSeek => false;
        public override bool CanWrite => transport.CanWrite;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer) =>
            _offset < prefix.Length ? ReadPrefix(buffer) : transport.Read(buffer);

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                return ValueTask.FromCanceled<int>(cancellationToken);
            }

            return _offset < prefix.Length
                ? ValueTask.FromResult(ReadPrefix(buffer.Span))
                : transport.ReadAsync(buffer, cancellationToken);
        }

        private int ReadPrefix(Span<byte> buffer)
        {
            var count = Math.Min(prefix.Length - _offset, buffer.Length);
            prefix.AsSpan(_offset, count).CopyTo(buffer);
            _offset += count;
            return count;
        }

        public override void Flush() => transport.Flush();
        public override Task FlushAsync(CancellationToken cancellationToken) => transport.FlushAsync(cancellationToken);
        public override void Write(byte[] buffer, int offset, int count) => transport.Write(buffer, offset, count);
        public override void Write(ReadOnlySpan<byte> buffer) => transport.Write(buffer);
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            transport.WriteAsync(buffer, offset, count, cancellationToken);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            transport.WriteAsync(buffer, cancellationToken);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                transport.Dispose();
            }

            base.Dispose(disposing);
        }

        public override ValueTask DisposeAsync() => transport.DisposeAsync();
    }
}

public sealed class ProxyException : Exception
{
    public ProxyException(string message) : base(message)
    {
    }

    public ProxyException(string message, Exception inner) : base(message, inner)
    {
    }
}
