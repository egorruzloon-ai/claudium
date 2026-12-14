using BrowserGuard.Core.Models;

namespace BrowserGuard.Core.Chromium;

/// <summary>Outcome of a restore request. Only <see cref="Restored"/> removed the rules.</summary>
public enum RestoreOutcome
{
    /// <summary>Rules were removed and the journal is gone.</summary>
    Restored = 0,

    /// <summary>Nothing to restore: no rules were applied in this session.</summary>
    NothingToDo = 1,

    /// <summary>The managed browser is still (or may still be) alive. Isolation was kept.</summary>
    BrowserStillRunning = 2,

    /// <summary>Restore failed or elevation was declined. Rules stay in place.</summary>
    Failed = 3,
}

public sealed record RestoreResult
{
    public RestoreOutcome Outcome { get; init; } = RestoreOutcome.Failed;

    /// <summary>User-facing explanation; never a success message for a failed restore.</summary>
    public string? Message { get; init; }

    /// <summary>True when Browser Guard rules are still applied after this call.</summary>
    public bool IsolationPreserved { get; init; }

    public BrowserLivenessReport? Liveness { get; init; }

    /// <summary>True when the caller must offer the manual "restore network" path.</summary>
    public bool NeedsManualRestore { get; init; }
}

/// <summary>
/// Owns the "restore network access" decision. One place decides whether the managed browser
/// may be considered closed, and one place serialises the elevation so that overlapping
/// stop/exit/closed handlers cannot each open a separate UAC prompt.
/// </summary>
public sealed class IsolationRestoreCoordinator
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Func<CancellationToken, Task> _restore;
    private readonly Func<BrowserLivenessReport> _probeLiveness;
    private readonly Func<bool> _hasAppliedRules;
    private bool _restored;

    /// <param name="restore">Performs the elevated removal of Browser Guard rules.</param>
    /// <param name="probeLiveness">Reports whether the managed browser is alive.</param>
    /// <param name="hasAppliedRules">
    /// True while this session believes Browser Guard rules are (or may be) applied. When it is
    /// false the coordinator does not ask for elevation at all.
    /// </param>
    public IsolationRestoreCoordinator(
        Func<CancellationToken, Task> restore,
        Func<BrowserLivenessReport> probeLiveness,
        Func<bool> hasAppliedRules)
    {
        ArgumentNullException.ThrowIfNull(restore);
        ArgumentNullException.ThrowIfNull(probeLiveness);
        ArgumentNullException.ThrowIfNull(hasAppliedRules);

        _restore = restore;
        _probeLiveness = probeLiveness;
        _hasAppliedRules = hasAppliedRules;
    }

    /// <summary>
    /// True when a previous call removed the rules.
    /// </summary>
    public bool IsRestored => _restored;

    /// <summary>
    /// Marks rules as applied again (a new launch after a successful restore).
    /// </summary>
    public void MarkApplied() => _restored = false;

    /// <summary>
    /// Restores network access. Callers may race: only the first one performs work, the others
    /// receive the same outcome without a second elevation request.
    /// <para>
    /// There is deliberately no parameter that permits restoring while the browser is alive or
    /// unverifiable. <see cref="BrowserLiveness.Alive"/> and <see cref="BrowserLiveness.Unknown"/>
    /// both forbid the removal of the rules, on every path, including the manual button.
    /// </para>
    /// </summary>
    public Task<RestoreResult> RestoreAsync(CancellationToken cancellationToken = default) =>
        RestoreCoreAsync(_probeLiveness, cancellationToken);

    /// <summary>
    /// Recovery for stale rules after a reboot or an unclean shutdown, where no browser that
    /// Claudium started can still be running. This is not a way around the liveness check:
    /// the caller supplies a fresh process-table sample and a proof of exit derived from it.
    /// </summary>
    /// <param name="recoveryProbe">
    /// Returns <see cref="BrowserLiveness.Exited"/> only when the sample proves that the
    /// browser behind the rules cannot be running. <see cref="BrowserLiveness.Unknown"/> and
    /// <see cref="BrowserLiveness.Alive"/> are both refused.
    /// </param>
    public async Task<RestoreResult> RestoreStaleAsync(
        Func<BrowserLivenessReport> recoveryProbe,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(recoveryProbe);

        return await RestoreCoreAsync(recoveryProbe, cancellationToken).ConfigureAwait(false);
    }

    private async Task<RestoreResult> RestoreCoreAsync(
        Func<BrowserLivenessReport> probeLiveness,
        CancellationToken cancellationToken)
    {
        try
        {
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // Nothing was attempted, so whatever was applied is still applied.
            return new RestoreResult
            {
                Outcome = RestoreOutcome.Failed,
                Message = "Восстановление сети отменено. Правила изоляции остались.",
                IsolationPreserved = !_restored,
                NeedsManualRestore = !_restored,
            };
        }

        try
        {
            if (_restored)
            {
                return new RestoreResult
                {
                    Outcome = RestoreOutcome.NothingToDo,
                    Message = "Правила изоляции уже сняты.",
                    IsolationPreserved = false,
                };
            }

            if (!_hasAppliedRules())
            {
                _restored = true;
                return new RestoreResult
                {
                    Outcome = RestoreOutcome.NothingToDo,
                    Message = "Правила изоляции не применялись.",
                    IsolationPreserved = false,
                };
            }

            // Never hand back the network while a managed browser may still be using it.
            // Alive and Unknown both keep the rules: there is no user override.
            var liveness = probeLiveness();
            if (!liveness.ProvesExited)
            {
                return new RestoreResult
                {
                    Outcome = RestoreOutcome.BrowserStillRunning,
                    Message = liveness.Liveness == BrowserLiveness.Alive
                        ? "Браузер Claudium ещё запущен. Сеть остаётся изолированной."
                        : "Не удалось убедиться, что браузер закрыт. Сеть остаётся изолированной.",
                    IsolationPreserved = true,
                    Liveness = liveness,
                    NeedsManualRestore = true,
                };
            }

            try
            {
                await _restore(cancellationToken).ConfigureAwait(false);
            }
            catch (IsolationException ex)
            {
                // A declined UAC or a failed removal leaves the rules in place (fail closed).
                // The flag stays "applied", so a retry is possible but nothing retries by itself.
                return new RestoreResult
                {
                    Outcome = RestoreOutcome.Failed,
                    Message = ex.Message,
                    IsolationPreserved = true,
                    Liveness = liveness,
                    NeedsManualRestore = true,
                };
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return new RestoreResult
                {
                    Outcome = RestoreOutcome.Failed,
                    Message = "Восстановление сети отменено. Правила изоляции остались.",
                    IsolationPreserved = true,
                    Liveness = liveness,
                    NeedsManualRestore = true,
                };
            }

            _restored = true;
            return new RestoreResult
            {
                Outcome = RestoreOutcome.Restored,
                Message = "Правила изоляции сняты.",
                IsolationPreserved = false,
                Liveness = liveness,
            };
        }
        finally
        {
            _gate.Release();
        }
    }
}
