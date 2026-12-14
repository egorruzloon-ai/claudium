using System.Text;
using BrowserGuard.Core.Broker;
using BrowserGuard.Core.Firewall;

namespace BrowserGuard.UnitTests;

public sealed class BrokerFramingTests
{
    [Fact]
    public async Task RoundTrip_PreservesPayload()
    {
        await using var stream = new MemoryStream();
        var payload = Encoding.UTF8.GetBytes("""{"Command":"GetStatus"}""");

        await BrokerFraming.WriteAsync(stream, payload);
        stream.Position = 0;

        var read = await BrokerFraming.ReadAsync(stream);
        Assert.NotNull(read);
        Assert.Equal(payload, read);
    }

    [Fact]
    public async Task MultipleFrames_AreReadInOrder()
    {
        await using var stream = new MemoryStream();
        await BrokerFraming.WriteAsync(stream, "first"u8.ToArray());
        await BrokerFraming.WriteAsync(stream, "second"u8.ToArray());
        stream.Position = 0;

        Assert.Equal("first", Encoding.UTF8.GetString((await BrokerFraming.ReadAsync(stream))!));
        Assert.Equal("second", Encoding.UTF8.GetString((await BrokerFraming.ReadAsync(stream))!));
        Assert.Null(await BrokerFraming.ReadAsync(stream));
    }

    [Fact]
    public async Task ZeroLengthFrame_IsRejected()
    {
        await using var stream = new MemoryStream();
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            BrokerFraming.WriteAsync(stream, ReadOnlyMemory<byte>.Empty));
    }

    [Fact]
    public async Task TruncatedHeader_Throws()
    {
        await using var stream = new MemoryStream([0x00, 0x01]);
        await Assert.ThrowsAsync<InvalidDataException>(() => BrokerFraming.ReadAsync(stream));
    }

    [Fact]
    public async Task AbsurdLength_IsRejected()
    {
        await using var stream = new MemoryStream([0x7F, 0xFF, 0xFF, 0xFF]);
        await Assert.ThrowsAsync<InvalidDataException>(() => BrokerFraming.ReadAsync(stream));
    }

    [Fact]
    public async Task TruncatedPayload_Throws()
    {
        await using var stream = new MemoryStream();
        var header = new byte[4];
        System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(header, 10);
        await stream.WriteAsync(header);
        await stream.WriteAsync("abc"u8.ToArray());
        stream.Position = 0;

        await Assert.ThrowsAsync<InvalidDataException>(() => BrokerFraming.ReadAsync(stream));
    }
}

public sealed class WindowsPathTests
{
    [Theory]
    [InlineData(@"C:\dir\file.exe", true)]
    [InlineData(@"C:/dir/file.exe", true)]
    [InlineData(@"\\server\share\file.exe", true)]
    [InlineData(@"chrome.exe", false)]
    [InlineData(@"dir\file.exe", false)]
    [InlineData("C:", false)]
    [InlineData("", false)]
    public void IsAbsolute_MatchesWindowsSemantics(string path, bool expected)
    {
        Assert.Equal(expected, WindowsPath.IsAbsolute(path));
    }

    [Fact]
    public void GetDirectoryName_HandlesBothSeparators()
    {
        Assert.Equal(@"C:\Program Files\Chromium", WindowsPath.GetDirectoryName(@"C:\Program Files\Chromium\chrome.exe"));
        Assert.Equal("/opt/chromium", WindowsPath.GetDirectoryName("/opt/chromium/chrome"));
    }

    [Fact]
    public void Combine_UsesWindowsSeparator()
    {
        Assert.Equal(
            @"C:\Chrome\crashpad_handler.exe",
            WindowsPath.Combine(@"C:\Chrome", "crashpad_handler.exe"));
    }
}
