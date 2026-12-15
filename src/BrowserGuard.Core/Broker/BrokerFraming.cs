using System.Buffers.Binary;

namespace BrowserGuard.Core.Broker;

/// <summary>
/// Length-prefixed framing for the broker pipe. A half-close is not portable on named
/// pipes, so both sides exchange one 4-byte big-endian length followed by UTF-8 JSON.
/// </summary>
public static class BrokerFraming
{
    public const int MaxFrameBytes = 1024 * 1024;

    public static async Task WriteAsync(
        Stream stream,
        ReadOnlyMemory<byte> payload,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);

        if (payload.Length is 0 or > MaxFrameBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(payload), "Недопустимый размер сообщения.");
        }

        var header = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(header, payload.Length);
        await stream.WriteAsync(header, cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Completes a one-request exchange after the client reads the response and closes.</summary>
    public static async Task WriteResponseAsync(
        Stream stream,
        ReadOnlyMemory<byte> payload,
        CancellationToken cancellationToken = default)
    {
        await WriteAsync(stream, payload, cancellationToken).ConfigureAwait(false);

        // The server's Disconnect can discard unread bytes. Let the client close first.
        if (await stream.ReadAsync(new byte[1], cancellationToken).ConfigureAwait(false) != 0)
        {
            throw new InvalidDataException("После ответа клиент должен закрыть канал.");
        }
    }

    /// <summary>Returns null on a clean end of stream before any byte of a new frame.</summary>
    public static async Task<byte[]?> ReadAsync(
        Stream stream,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);

        var header = new byte[4];
        var read = 0;
        while (read < header.Length)
        {
            var chunk = await stream.ReadAsync(header.AsMemory(read), cancellationToken).ConfigureAwait(false);
            if (chunk == 0)
            {
                return read == 0 ? null : throw new InvalidDataException("Обрыв сообщения.");
            }

            read += chunk;
        }

        var length = BinaryPrimitives.ReadInt32BigEndian(header);
        if (length is <= 0 or > MaxFrameBytes)
        {
            throw new InvalidDataException("Некорректная длина сообщения брокера.");
        }

        var payload = new byte[length];
        read = 0;
        while (read < length)
        {
            var chunk = await stream.ReadAsync(payload.AsMemory(read), cancellationToken).ConfigureAwait(false);
            if (chunk == 0)
            {
                throw new InvalidDataException("Обрыв сообщения.");
            }

            read += chunk;
        }

        return payload;
    }
}
