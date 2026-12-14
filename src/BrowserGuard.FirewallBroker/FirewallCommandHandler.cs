using BrowserGuard.Core.Broker;
using BrowserGuard.Core.Firewall;
using BrowserGuard.Core.Models;

namespace BrowserGuard.Broker;

/// <summary>One protected journal and one serialized ruleset for this Windows installation.</summary>
internal sealed class FirewallCommandHandler(string ownerSid)
{
    internal BrokerResponse Execute(BrokerRequest request)
    {
        try
        {
            using var operation = FirewallStorage.OpenOperation();
            using var policy = WindowsFirewallPolicy.Open();
            var journal = FirewallStorage.ReadJournal();
            if (journal is not null && !string.Equals(journal.OwnerSid, ownerSid, StringComparison.Ordinal))
            {
                return BrokerResponse.Failed("Правила принадлежат другому пользователю Windows.");
            }

            return request.Command switch
            {
                BrokerCommand.GetStatus => new BrokerResponse { Ok = true, State = policy.Inspect(journal) },
                BrokerCommand.VerifyLaunch => VerifyLaunch(request, policy, journal),
                BrokerCommand.Apply => Apply(request, policy, journal),
                BrokerCommand.Remove => new BrokerResponse { Ok = true, State = FirewallRecovery.Restore(policy, journal, ownerSid) },
                _ => BrokerResponse.Failed("Неизвестная команда."),
            };
        }
        catch (Exception ex)
        {
            return BrokerResponse.Failed($"Операция изоляции не выполнена: {ex.Message}");
        }
    }

    private static BrokerResponse VerifyLaunch(BrokerRequest request, WindowsFirewallPolicy policy, FirewallJournal? journal)
    {
        if (journal?.Mode != IsolationMode.LoopbackOnly || request.BrowserProcessId is not > 0 ||
            !string.Equals(WindowsPath.Normalize(journal.ChromePath), request.BrowserPath, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(WindowsPath.Normalize(WindowsPath.ReadProcessImage(request.BrowserProcessId.Value)),
                request.BrowserPath, StringComparison.OrdinalIgnoreCase) ||
            !policy.Inspect(journal).Applied)
        {
            return BrokerResponse.Failed("Запуск отменён: защита для этого Chromium не подтверждена.");
        }

        return new BrokerResponse { Ok = true };
    }

    private BrokerResponse Apply(BrokerRequest request, WindowsFirewallPolicy policy, FirewallJournal? journal)
    {
        var path = WindowsPath.RequireLocalBrowserExecutable(request.BrowserPath!);
        var plan = FirewallPlanBuilder.Build(IsolationMode.LoopbackOnly, [path]);

        if (!policy.CanEnforceRules())
        {
            return BrokerResponse.Failed("Windows Firewall не может обеспечить блокировку для всех сетевых профилей.");
        }

        if (journal is not null)
        {
            var previous = journal.ToPlan();
            if (previous.Mode != plan.Mode || !string.Equals(previous.ProxyIp, plan.ProxyIp, StringComparison.Ordinal) ||
                !WindowsPath.Normalize(previous.ChromePath).Equals(WindowsPath.Normalize(plan.ChromePath),
                    StringComparison.OrdinalIgnoreCase))
            {
                return BrokerResponse.Failed("Сначала завершите предыдущий сеанс и восстановите сеть для его правил.");
            }
        }
        else if (policy.ListRuleNames(FirewallPlanBuilder.RulePrefix).Count > 0)
        {
            return BrokerResponse.Failed("Обнаружены прежние правила без доверенного журнала. Требуется ручное восстановление.");
        }

        var missing = journal is null ? plan.Rules : policy.GetMissingRules(plan);
        if (missing.Count > 0 && !FirewallRecovery.ProveExit(plan))
        {
            return BrokerResponse.Failed("Закройте процессы этого Chromium перед применением недостающих правил.");
        }

        if (journal is null)
        {
            journal = FirewallJournal.Create(plan, ownerSid, DateTimeOffset.UtcNow);
            WriteJournal(journal);
        }

        // A failed or interrupted apply keeps the journal and all blocks already installed.
        policy.Add(missing);
        var state = policy.Inspect(journal);
        return state.Applied
            ? new BrokerResponse { Ok = true, RuleNames = plan.RuleNames, State = state }
            : BrokerResponse.Failed("Полный действующий набор правил изоляции не подтверждён.");
    }

    private static void WriteJournal(FirewallJournal journal)
    {
        var path = FirewallStorage.JournalPath;
        var temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                var bytes = System.Text.Encoding.UTF8.GetBytes(FirewallJournalSerializer.Serialize(journal));
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }

            File.Move(temp, path);
        }
        finally
        {
            File.Delete(temp);
        }
    }
}
