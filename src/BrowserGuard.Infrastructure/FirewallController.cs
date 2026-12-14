using BrowserGuard.Core.Abstractions;
using BrowserGuard.Core.Broker;
using BrowserGuard.Core.Firewall;
using BrowserGuard.Core.Models;
using Microsoft.Extensions.Logging;

namespace BrowserGuard.Infrastructure;

/// <summary>
/// Applies isolation through the elevated helper. The application itself never touches
/// firewall rules, so it can stay unelevated. Every operation reports the real rule count
/// from the helper; nothing is claimed on the app side.
/// </summary>
public sealed class FirewallController : IFirewallController
{
    private readonly FirewallBrokerClient _client;
    private readonly ILogger<FirewallController> _logger;

    public FirewallController(FirewallBrokerClient client, string journalPath, ILogger<FirewallController> logger)
    {
        _client = client;
        if (!string.Equals(journalPath, FirewallStorage.JournalPath, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("Ожидался журнал в защищённом каталоге брокера.", nameof(journalPath));
        }
        _logger = logger;
    }

    /// <summary>
    /// True only when the helper exists and we are on Windows. The UI must not offer a switch
    /// that cannot work.
    /// </summary>
    public bool IsSupported => _client.IsAvailable && WindowsFirewallPolicy.IsAvailable;

    /// <summary>
    /// Reads the live rules and journal through the registered service without a UAC prompt.
    /// </summary>
    public async Task<IsolationState> GetStateAsync(CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows() || !WindowsFirewallPolicy.IsAvailable)
        {
            return IsolationState.Unknown;
        }

        try
        {
            var response = await _client.SendAsync(BrokerCommand.GetStatus, cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            return response.State;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Состояние правил Windows Firewall не подтверждено.");
            return IsolationState.Unknown with
            {
                RestorePending = File.Exists(FirewallStorage.JournalPath),
                Details = "Действующая изоляция не подтверждена.",
            };
        }
    }

    public async Task<IsolationState> ApplyAsync(
        string browserExecutablePath,
        CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows() || !WindowsFirewallPolicy.IsAvailable)
        {
            throw new IsolationException("Windows Firewall API недоступен.");
        }

        string executable;
        try
        {
            executable = WindowsPath.RequireLocalBrowserExecutable(browserExecutablePath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            throw new IsolationException("Не удалось проверить локальный путь к Chromium.", ex);
        }

        var response = await _client.SendAsync(
            BrokerCommand.Apply,
            browserPath: executable,
            cancellationToken: cancellationToken).ConfigureAwait(false);

        if (!response.State.Applied || response.State.Mode != IsolationMode.LoopbackOnly)
        {
            throw new IsolationException("Не подтверждён полный действующий набор правил изоляции.");
        }

        _logger.LogInformation(
            "Изоляция применена: режим {Mode}, правил {Count}.",
            response.State.Mode,
            response.State.RuleCount);
        return response.State;
    }

    public async Task ConfirmLaunchAsync(string executable, int processId, CancellationToken cancellationToken = default)
    {
        await _client.SendAsync(BrokerCommand.VerifyLaunch, browserPath: executable,
            cancellationToken: cancellationToken, browserProcessId: processId).ConfigureAwait(false);
    }

    public async Task RestoreAsync(CancellationToken cancellationToken = default)
    {
        if (!IsSupported)
        {
            throw new IsolationException(
                "Сетевая изоляция недоступна: помощник брандмауэра не найден.");
        }

        var response = await _client.SendAsync(BrokerCommand.Remove, cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        if (response.State.RuleCount != 0 || response.State.RestorePending)
        {
            throw new IsolationException("Восстановление сети не подтверждено.");
        }

        _logger.LogInformation("Правила изоляции удалены: {Count}.", response.State.RuleCount);
    }

    /// <inheritdoc />
    public string? GetJournalExecutablePath() => ReadJournal()?.ChromePath;

    private FirewallJournal? ReadJournal()
    {
        try
        {
            if (!OperatingSystem.IsWindows() || !FirewallStorage.IsInstalled())
            {
                return null;
            }

            return FirewallStorage.ReadJournal();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger.LogWarning(ex, "Не удалось прочитать журнал правил.");
            return null;
        }
    }
}
