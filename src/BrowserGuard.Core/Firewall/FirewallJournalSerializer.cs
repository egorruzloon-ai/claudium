using System.Text.Json;
using System.Text.Json.Serialization;

namespace BrowserGuard.Core.Firewall;

/// <summary>Journal persistence shared by the app and the elevated helper.</summary>
public static class FirewallJournalSerializer
{
    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() },
    };

    public static string Serialize(FirewallJournal journal)
    {
        ArgumentNullException.ThrowIfNull(journal);
        return JsonSerializer.Serialize(journal, Options);
    }

    public static bool TryParse(string? json, out FirewallJournal journal)
    {
        journal = new FirewallJournal();
        if (string.IsNullOrWhiteSpace(json))
        {
            return false;
        }

        try
        {
            var parsed = JsonSerializer.Deserialize<FirewallJournal>(json, Options);
            if (parsed is null || !parsed.IsSchemaSupported || parsed.RuleNames is not { Count: > 0 })
            {
                return false;
            }

            journal = parsed;
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }
}
