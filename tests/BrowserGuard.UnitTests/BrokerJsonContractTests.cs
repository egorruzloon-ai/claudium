using BrowserGuard.Core.Broker;
using BrowserGuard.Core.Models;

namespace BrowserGuard.UnitTests;

/// <summary>
/// The app and the helper are separate executables, so their JSON contract must be
/// exercised explicitly. A mismatch here caused a real "Пустой запрос" failure on Windows.
/// </summary>
public sealed class BrokerJsonContractTests
{
    [Fact]
    public void RequestRoundTripsThroughTheSharedContract()
    {
        var request = new BrokerRequest
        {
            Command = BrokerCommand.Apply,
            Mode = IsolationMode.LoopbackOnly,
            BrowserPath = @"C:\Chrome\chrome.exe",
        };

        var payload = BrokerJson.Serialize(request);
        var parsed = BrokerJson.Deserialize<BrokerRequest>(payload);

        Assert.NotNull(parsed);
        Assert.Equal(BrokerCommand.Apply, parsed!.Command);
        Assert.Equal(IsolationMode.LoopbackOnly, parsed.Mode);
        Assert.Equal(request.BrowserPath, parsed.BrowserPath);
    }

    [Fact]
    public void CommandIsWrittenAsAName()
    {
        var json = System.Text.Encoding.UTF8.GetString(
            BrokerJson.Serialize(new BrokerRequest { Command = BrokerCommand.Remove }));

        Assert.Contains("\"Remove\"", json, StringComparison.Ordinal);
        Assert.DoesNotContain("\"Command\":3", json, StringComparison.Ordinal);
    }

    [Fact]
    public void NumericEnumsAreStillAccepted()
    {
        const string json = """
            {"SchemaVersion":1,"Command":1,"Mode":0}
            """;

        var parsed = BrokerJson.Deserialize<BrokerRequest>(System.Text.Encoding.UTF8.GetBytes(json));

        Assert.NotNull(parsed);
        Assert.Equal(BrokerCommand.GetStatus, parsed!.Command);
    }

    [Fact]
    public void ResponseRoundTripsIncludingState()
    {
        var response = new BrokerResponse
        {
            Ok = true,
            RuleNames = ["BrowserGuard-A-TCP"],
            State = new IsolationState
            {
                Applied = true,
                Mode = IsolationMode.LoopbackOnly,
                RuleCount = 3,
            },
        };

        var parsed = BrokerJson.Deserialize<BrokerResponse>(BrokerJson.Serialize(response));

        Assert.NotNull(parsed);
        Assert.True(parsed!.Ok);
        Assert.True(parsed.State.Applied);
        Assert.Equal(IsolationMode.LoopbackOnly, parsed.State.Mode);
        Assert.Single(parsed.RuleNames);
    }
}
