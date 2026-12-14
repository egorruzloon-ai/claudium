using System.Text.Json;
using System.Text.Json.Serialization;
using BrowserGuard.Core.Models;

namespace BrowserGuard.UnitTests;

public sealed class MandatoryIsolationTests
{
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() },
    };

    [Fact]
    public void SavingLegacySettingsDropsObsoleteIsolationOptions()
    {
        const string json = """
            {
              "Network": {
                "IsolationEnabled": false,
                "IsolationMode": "AllowOnlyProxy",
                "AutoCheckOnStartup": false,
                "WebRtcCheckEnabled": false
              },
              "Language": "English",
              "OnboardingCompleted": true
            }
            """;

        var settings = Assert.IsType<AppSettings>(JsonSerializer.Deserialize<AppSettings>(json, Options));
        var saved = JsonSerializer.Serialize(settings, Options);

        Assert.DoesNotContain("IsolationEnabled", saved);
        Assert.DoesNotContain("IsolationMode", saved);
        Assert.False(settings.Network.AutoCheckOnStartup);
        Assert.False(settings.Network.WebRtcCheckEnabled);
        Assert.Equal(UiLanguageCode.English, settings.Language);
        Assert.True(settings.OnboardingCompleted);
    }
}
