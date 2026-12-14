using System.Text.Json;
using System.Text.Json.Serialization;

namespace BrowserGuard.Core.Broker;

/// <summary>
/// Single JSON contract for the broker pipe. Both the app and the elevated helper must use
/// these options: a client/server mismatch is invisible until a real Windows run and was the
/// cause of a "Пустой запрос" failure. Enums are written as names, numbers are still accepted.
/// </summary>
public static class BrokerJson
{
    public static JsonSerializerOptions Options { get; } = new()
    {
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() },
    };

    public static byte[] Serialize<T>(T value) =>
        JsonSerializer.SerializeToUtf8Bytes(value, Options);

    public static T? Deserialize<T>(ReadOnlySpan<byte> payload) =>
        JsonSerializer.Deserialize<T>(payload, Options);
}
