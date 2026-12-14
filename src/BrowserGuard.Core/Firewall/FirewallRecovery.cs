using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.Versioning;
using BrowserGuard.Core.Models;

namespace BrowserGuard.Core.Firewall;

[SupportedOSPlatform("windows")]
public static class FirewallRecovery
{
    /// <summary>Restores only rules matching the trusted journal. The caller holds the firewall operation lock.</summary>
    public static IsolationState Restore(WindowsFirewallPolicy policy, FirewallJournal? journal, string ownerSid)
    {
        var existing = policy.ListRuleNames(FirewallPlanBuilder.RulePrefix);
        if (journal is null)
        {
            if (existing.Count != 0)
            {
                throw new IsolationException("Не найден доверенный журнал Claudium. Требуется ручное восстановление.");
            }

            return policy.Inspect(null);
        }

        if (!string.Equals(journal.OwnerSid, ownerSid, StringComparison.Ordinal))
        {
            throw new IsolationException("Правила принадлежат другому пользователю Windows.");
        }

        var plan = journal.ToPlan();
        policy.GetMissingRules(plan);
        if (!ProveExit(plan))
        {
            throw new IsolationException("Chromium ещё работает или его завершение не удалось подтвердить.");
        }

        policy.Remove(existing);
        if (policy.ListRuleNames(FirewallPlanBuilder.RulePrefix).Count != 0)
        {
            throw new IsolationException("Часть правил осталась. Журнал сохранён.");
        }

        File.Delete(FirewallStorage.JournalPath);
        return policy.Inspect(null);
    }

    /// <summary>Checks each executable in the trusted plan. An inaccessible process keeps isolation active.</summary>
    public static bool ProveExit(FirewallPlan plan) => ProveExit(plan.Rules.Select(rule => rule.ApplicationPath));

    public static bool ProveExit(string executablePath) => ProveExit([executablePath]);

    private static bool ProveExit(IEnumerable<string> executablePaths)
    {
        foreach (var group in executablePaths.GroupBy(Path.GetFileNameWithoutExtension, StringComparer.OrdinalIgnoreCase))
        {
            var paths = group.Select(WindowsPath.Normalize).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var processes = Process.GetProcessesByName(group.Key!);
            try
            {
                foreach (var process in processes)
                {
                    if (process.HasExited)
                    {
                        continue;
                    }

                    try
                    {
                        var path = WindowsPath.ReadProcessImage(process.Id);
                        if (path is null || paths.Contains(WindowsPath.Normalize(path)))
                        {
                            return false;
                        }
                    }
                    catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or NotSupportedException)
                    {
                        if (!process.HasExited)
                        {
                            return false;
                        }
                    }
                }
            }
            finally
            {
                foreach (var process in processes)
                {
                    process.Dispose();
                }
            }
        }

        return true;
    }
}
