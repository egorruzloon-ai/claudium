using System.Net;
using BrowserGuard.Core.Models;

namespace BrowserGuard.Core.Firewall;

/// <summary>
/// Builds the rule set for both isolation modes (docs/KILL-SWITCH.md, sections 3–4).
/// Only outbound block rules are created: Windows Firewall lets block rules win over allow
/// rules, so "allow only the proxy" is expressed as "block everything else".
/// </summary>
public static class FirewallPlanBuilder
{
    public const string RulePrefix = "BrowserGuard-";
    public const string CrashpadFileName = "crashpad_handler.exe";

    /// <summary>Every IPv6 address. "::/0" is rejected by the firewall API, so two /1 blocks are used.</summary>
    public const string AllIpv6 = "::/1,8000::/1";

    public static FirewallPlan Build(
        IsolationMode mode,
        IReadOnlyList<string> browserExecutablePaths,
        IPAddress? proxyIp = null)
    {
        ArgumentNullException.ThrowIfNull(browserExecutablePaths);

        if (mode == IsolationMode.Disabled)
        {
            throw new ArgumentException("Режим изоляции отключён: правила не строятся.", nameof(mode));
        }

        var paths = NormalizePaths(browserExecutablePaths);
        if (paths.Count == 0)
        {
            throw new ArgumentException("Не указан путь к исполняемому файлу браузера.", nameof(browserExecutablePaths));
        }

        return mode switch
        {
            IsolationMode.LoopbackOnly => BuildLoopbackOnly(paths),
            IsolationMode.AllowOnlyProxy => BuildAllowOnlyProxy(paths, proxyIp),
            _ => throw new ArgumentException($"Неизвестный режим изоляции: {mode}.", nameof(mode)),
        };
    }

    private static FirewallPlan BuildLoopbackOnly(IReadOnlyList<string> paths)
    {
        var rules = new List<FirewallRuleSpec>();

        for (var i = 0; i < paths.Count; i++)
        {
            rules.Add(new FirewallRuleSpec
            {
                Name = $"{RulePrefix}A{IndexSuffix(i)}-TCP",
                Protocol = FirewallProtocol.Tcp,
                ApplicationPath = paths[i],
                Description = "Browser Guard: блокировка исходящего TCP браузера (режим A).",
            });

            rules.Add(new FirewallRuleSpec
            {
                Name = $"{RulePrefix}A{IndexSuffix(i)}-UDP",
                Protocol = FirewallProtocol.Udp,
                ApplicationPath = paths[i],
                Description = "Browser Guard: блокировка исходящего UDP браузера (режим A).",
            });

            var crashpad = WindowsPath.Combine(WindowsPath.GetDirectoryName(paths[i]), CrashpadFileName);
            rules.Add(new FirewallRuleSpec
            {
                Name = $"{RulePrefix}A{IndexSuffix(i)}-Crashpad",
                Protocol = FirewallProtocol.Any,
                ApplicationPath = crashpad,
                Description = "Browser Guard: блокировка сети для crashpad_handler (режим A).",
            });
        }

        return new FirewallPlan
        {
            Mode = IsolationMode.LoopbackOnly,
            Rules = rules,
            ChromePath = paths[0],
        };
    }

    private static FirewallPlan BuildAllowOnlyProxy(IReadOnlyList<string> paths, IPAddress? proxyIp)
    {
        if (proxyIp is null || proxyIp.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
        {
            throw new ArgumentException(
                "Для режима B нужен IPv4-адрес прокси: Chromium получит IP-литерал.",
                nameof(proxyIp));
        }

        var complement = CidrRange.ComplementOf(proxyIp)
            .Select(range => range.ToCidr())
            .ToArray();

        var rules = new List<FirewallRuleSpec>();

        for (var i = 0; i < paths.Count; i++)
        {
            for (var block = 0; block < complement.Length; block++)
            {
                rules.Add(new FirewallRuleSpec
                {
                    Name = $"{RulePrefix}B{IndexSuffix(i)}-v4-{block:00}",
                    Protocol = FirewallProtocol.Tcp,
                    ApplicationPath = paths[i],
                    RemoteAddresses = complement[block],
                    Description = $"Browser Guard: блокировка IPv4 {complement[block]} вне IP прокси (режим B).",
                });
            }

            rules.Add(new FirewallRuleSpec
            {
                Name = $"{RulePrefix}B{IndexSuffix(i)}-UDP",
                Protocol = FirewallProtocol.Udp,
                ApplicationPath = paths[i],
                Description = "Browser Guard: блокировка исходящего UDP браузера (режим B).",
            });

            rules.Add(new FirewallRuleSpec
            {
                Name = $"{RulePrefix}B{IndexSuffix(i)}-v6",
                Protocol = FirewallProtocol.Any,
                ApplicationPath = paths[i],
                // Windows Firewall rejects "::/0"; two /1 blocks cover all IPv6.
                RemoteAddresses = AllIpv6,
                Description = "Browser Guard: блокировка IPv6 браузера (режим B).",
            });

            var crashpad = WindowsPath.Combine(WindowsPath.GetDirectoryName(paths[i]), CrashpadFileName);
            rules.Add(new FirewallRuleSpec
            {
                Name = $"{RulePrefix}B{IndexSuffix(i)}-Crashpad",
                Protocol = FirewallProtocol.Any,
                ApplicationPath = crashpad,
                Description = "Browser Guard: блокировка сети для crashpad_handler (режим B).",
            });
        }

        return new FirewallPlan
        {
            Mode = IsolationMode.AllowOnlyProxy,
            Rules = rules,
            ChromePath = paths[0],
            ProxyIp = proxyIp.ToString(),
        };
    }

    private static string IndexSuffix(int index) => index == 0 ? string.Empty : $"-{index}";

    private static List<string> NormalizePaths(IReadOnlyList<string> paths)
    {
        var result = new List<string>();

        foreach (var path in paths)
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                continue;
            }

            var trimmed = path.Trim();
            if (!WindowsPath.IsAbsolute(trimmed))
            {
                throw new ArgumentException(
                    $"Путь к браузеру должен быть абсолютным: {trimmed}",
                    nameof(paths));
            }

            if (!result.Contains(trimmed, StringComparer.OrdinalIgnoreCase))
            {
                result.Add(trimmed);
            }
        }

        return result;
    }
}
