using System.Text.Json.Serialization;
using BrowserGuard.Core.Models;

namespace BrowserGuard.Core.Firewall;

/// <summary>
/// Written before rules are created and deleted after a clean restore. It is the only
/// source of rule names the broker is allowed to remove, so foreign rules are never touched.
/// </summary>
public sealed record FirewallJournal
{
    public const int CurrentSchemaVersion = 1;

    public int SchemaVersion { get; init; } = CurrentSchemaVersion;

    public IsolationMode Mode { get; init; } = IsolationMode.Disabled;

    public DateTimeOffset CreatedUtc { get; init; }

    public IReadOnlyList<string> RuleNames { get; init; } = [];

    public string? ChromePath { get; init; }

    public string? ProxyIp { get; init; }

    public string? OwnerSid { get; init; }

    public static FirewallJournal Create(
        FirewallPlan plan,
        string? ownerSid,
        DateTimeOffset createdAt)
    {
        ArgumentNullException.ThrowIfNull(plan);

        return new FirewallJournal
        {
            Mode = plan.Mode,
            CreatedUtc = createdAt,
            RuleNames = plan.RuleNames,
            ChromePath = plan.ChromePath,
            ProxyIp = plan.ProxyIp,
            OwnerSid = ownerSid,
        };
    }

    public FirewallPlan ToPlan()
    {
        if (Mode is not (IsolationMode.LoopbackOnly or IsolationMode.AllowOnlyProxy) ||
            string.IsNullOrWhiteSpace(ChromePath) ||
            !WindowsPath.IsLocalBrowserExecutable(ChromePath) ||
            (Mode == IsolationMode.AllowOnlyProxy && !System.Net.IPAddress.TryParse(ProxyIp, out _)))
        {
            throw new InvalidDataException("Журнал не содержит проверяемого плана изоляции.");
        }

        var plan = FirewallPlanBuilder.Build(Mode, [ChromePath],
            System.Net.IPAddress.TryParse(ProxyIp, out var address) ? address : null);
        if (!RuleNames.ToHashSet(StringComparer.OrdinalIgnoreCase).SetEquals(plan.RuleNames) ||
            RuleNames.Count != plan.Rules.Count)
        {
            throw new InvalidDataException("Набор правил в журнале не совпадает с планом.");
        }

        return plan;
    }

    /// <summary>
    /// Names that may be deleted. Anything without the Browser Guard prefix is dropped,
    /// even if it somehow ended up in a hand-edited journal.
    /// </summary>
    public IReadOnlyList<string> GetRemovableRuleNames() =>
        RuleNames
            .Where(IsOwnedRuleName)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

    public IReadOnlyList<string> GetRejectedRuleNames() =>
        RuleNames
            .Where(name => !IsOwnedRuleName(name))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

    [JsonIgnore]
    public bool IsSchemaSupported => SchemaVersion is > 0 and <= CurrentSchemaVersion;

    public static bool IsOwnedRuleName(string? name) =>
        !string.IsNullOrWhiteSpace(name) &&
        name.StartsWith(FirewallPlanBuilder.RulePrefix, StringComparison.OrdinalIgnoreCase);
}
