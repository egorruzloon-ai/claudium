using BrowserGuard.Core.Models;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace BrowserGuard.Core.Firewall;

/// <summary>
/// Thin wrapper over the Windows Firewall COM API (HNetCfg.FwPolicy2). Rules are created with
/// the HNetCfg.FWRule object; the API is used instead of netsh so results are structured and
/// independent of the Windows display language.
///
/// This type is only valid on Windows. It is compiled on Linux so the shared Core project
/// stays one assembly, but every member is guarded by <see cref="IsAvailable"/>.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsFirewallPolicy : IDisposable
{
    private const int NetFwProfileAll = 0x7FFFFFFF;
    private const int NetFwActionBlock = 0;
    private const int NetFwDirectionOut = 2;
    private const int NetFwRuleProtocolAny = 256;

    private readonly dynamic _policy;

    private WindowsFirewallPolicy(dynamic policy) => _policy = policy;

    public static bool IsAvailable =>
        OperatingSystem.IsWindows() &&
        Type.GetTypeFromProgID("HNetCfg.FwPolicy2") is not null;

    public static WindowsFirewallPolicy Open()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("Windows Firewall доступен только на Windows.");
        }

        var type = Type.GetTypeFromProgID("HNetCfg.FwPolicy2")
            ?? throw new InvalidOperationException("Не удалось загрузить Windows Firewall API.");
        var instance = Activator.CreateInstance(type)
            ?? throw new InvalidOperationException("Не удалось создать объект Windows Firewall API.");

        return new WindowsFirewallPolicy(instance);
    }

    /// <summary>Names of all rules that start with <paramref name="prefix"/>.</summary>
    public IReadOnlyList<string> ListRuleNames(string prefix)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(prefix);

        var result = new List<string>();
        var rules = (System.Collections.IEnumerable)_policy.Rules;
        foreach (var item in rules)
        {
            dynamic rule = item;
            string name = rule.Name;
            if (name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                result.Add(name);
            }
        }

        return result;
    }

    public IsolationState Inspect(FirewallJournal? journal)
    {
        var (names, missing) = ReadRules(journal?.ToPlan());
        var applied = journal is not null && missing.Count == 0 && CanEnforceRules();
        return new IsolationState
        {
            Applied = applied,
            AppliedAt = journal?.CreatedUtc,
            Mode = journal?.Mode ?? IsolationMode.Disabled,
            RuleCount = names.Count,
            RestorePending = journal is not null || names.Count > 0,
            Details = applied
                ? $"Подтверждён полный набор правил: {names.Count}."
                : "Действующая изоляция не подтверждена.",
        };
    }

    public bool CanEnforceRules()
    {
        var activeProfiles = (int)_policy.CurrentProfileTypes;
        if (activeProfiles == 0 || (activeProfiles & ~7) != 0 || (int)_policy.LocalPolicyModifyState != 0)
        {
            return false;
        }

        foreach (var profile in new[] { 1, 2, 4 })
        {
            if (!(bool)_policy.FirewallEnabled[profile])
            {
                return false;
            }
        }

        return true;
    }

    public IReadOnlyList<FirewallRuleSpec> GetMissingRules(FirewallPlan plan) => ReadRules(plan).Missing;

    private (List<string> Names, IReadOnlyList<FirewallRuleSpec> Missing) ReadRules(FirewallPlan? plan)
    {
        var names = new List<string>();
        var remaining = plan?.Rules.ToDictionary(spec => spec.Name, StringComparer.OrdinalIgnoreCase);
        var rules = (System.Collections.IEnumerable)_policy.Rules;
        foreach (var item in rules)
        {
            dynamic rule = item;
            string name = rule.Name;
            if (!name.StartsWith(FirewallPlanBuilder.RulePrefix, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            names.Add(name);
            if (remaining is not null &&
                (!remaining.Remove(name, out var expected) || !MatchesRule(rule, expected)))
            {
                throw new InvalidOperationException("Действующие правила Claudium не совпадают с планом изоляции.");
            }
        }

        return (names, remaining?.Values.ToArray() ?? []);
    }

    private static bool MatchesRule(dynamic rule, FirewallRuleSpec expected)
    {
        return string.Equals((string)rule.Grouping, "Browser Guard", StringComparison.Ordinal) &&
            (bool)rule.Enabled && (int)rule.Direction == NetFwDirectionOut &&
            (int)rule.Action == NetFwActionBlock && ((int)rule.Profiles & 7) == 7 &&
            (int)rule.Protocol == GetProtocol(expected.Protocol) &&
            WindowsPath.Normalize((string?)rule.ApplicationName).Equals(
                WindowsPath.Normalize(expected.ApplicationPath), StringComparison.OrdinalIgnoreCase) &&
            string.IsNullOrEmpty((string?)rule.ServiceName) &&
            string.Equals((string?)rule.InterfaceTypes, "All", StringComparison.OrdinalIgnoreCase) &&
            (rule.Interfaces is null || rule.Interfaces is Array { Length: 0 }) &&
            IsAny((string?)rule.LocalAddresses) && FirewallAddressSet.Matches((string?)rule.RemoteAddresses, expected.RemoteAddresses) &&
            (expected.Protocol == FirewallProtocol.Any ||
             (IsAny((string?)rule.LocalPorts) && IsAny((string?)rule.RemotePorts)));
    }

    private static bool IsAny(string? value) => string.IsNullOrEmpty(value) || value == "*";

    private static int GetProtocol(FirewallProtocol protocol) => protocol switch
    {
        FirewallProtocol.Tcp => 6,
        FirewallProtocol.Udp => 17,
        _ => NetFwRuleProtocolAny,
    };

    /// <summary>Creates all rules. Throws on the first failure; callers roll back.</summary>
    public void Add(IReadOnlyList<FirewallRuleSpec> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);

        if (rules.Count == 0)
        {
            return;
        }

        var collection = _policy.Rules;
        var ruleType = Type.GetTypeFromProgID("HNetCfg.FWRule")
            ?? throw new InvalidOperationException("Не удалось загрузить API правил брандмауэра.");

        foreach (var spec in rules)
        {
            var rule = Activator.CreateInstance(ruleType)
                ?? throw new InvalidOperationException("Не удалось создать правило брандмауэра.");

            dynamic typed = rule;
            typed.Name = spec.Name;
            typed.Description = string.IsNullOrEmpty(spec.Description) ? "Browser Guard" : spec.Description;
            typed.ApplicationName = spec.ApplicationPath;
            typed.Protocol = GetProtocol(spec.Protocol);
            typed.Direction = NetFwDirectionOut;
            typed.Action = NetFwActionBlock;
            typed.Enabled = true;
            typed.Profiles = NetFwProfileAll;
            typed.EdgeTraversal = false;
            typed.Grouping = "Browser Guard";

            if (!string.IsNullOrWhiteSpace(spec.RemoteAddresses))
            {
                typed.RemoteAddresses = spec.RemoteAddresses;
            }

            collection.Add(typed);
        }
    }

    /// <summary>Removes the supplied existing rules by name.</summary>
    public int Remove(IEnumerable<string> names)
    {
        ArgumentNullException.ThrowIfNull(names);

        var removed = 0;
        var collection = _policy.Rules;
        foreach (var name in names)
        {
            collection.Remove(name);
            removed++;
        }

        return removed;
    }

    public void Dispose() => Marshal.FinalReleaseComObject(_policy);
}
