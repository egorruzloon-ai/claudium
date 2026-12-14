using BrowserGuard.Core.Chromium;
using BrowserGuard.Core.Models;

namespace BrowserGuard.UnitTests;

/// <summary>
/// P1 regression tests: every restore path goes through one coordinator, so overlapping
/// shutdown/stop/closed handlers cannot each raise their own UAC prompt, and no path can hand
/// the network back while the managed browser may still be alive.
/// </summary>
public sealed class IsolationRestoreCoordinatorTests
{
    private static IsolationRestoreCoordinator Create(
        Func<CancellationToken, Task> restore,
        BrowserLivenessReport liveness,
        bool hasAppliedRules = true) =>
        new(restore, () => liveness, () => hasAppliedRules);

    [Fact]
    public async Task ProvenExit_RestoresOnce()
    {
        var calls = 0;
        var coordinator = Create(_ =>
        {
            Interlocked.Increment(ref calls);
            return Task.CompletedTask;
        }, BrowserLivenessReport.Exited());

        var result = await coordinator.RestoreAsync();

        Assert.Equal(RestoreOutcome.Restored, result.Outcome);
        Assert.False(result.IsolationPreserved);
        Assert.Equal(1, calls);
        Assert.True(coordinator.IsRestored);
    }

    [Fact]
    public async Task BrowserAlive_KeepsIsolation_AndNeverElevates()
    {
        var calls = 0;
        var coordinator = Create(_ =>
        {
            Interlocked.Increment(ref calls);
            return Task.CompletedTask;
        }, BrowserLivenessReport.Alive([1234]));

        var result = await coordinator.RestoreAsync();

        Assert.Equal(RestoreOutcome.BrowserStillRunning, result.Outcome);
        Assert.True(result.IsolationPreserved);
        Assert.True(result.NeedsManualRestore);
        Assert.Equal(0, calls);
    }

    [Fact]
    public async Task UnknownLiveness_FailsClosed_AndNeverElevates()
    {
        var calls = 0;
        var coordinator = Create(_ =>
        {
            Interlocked.Increment(ref calls);
            return Task.CompletedTask;
        }, BrowserLivenessReport.Unknown("таблица процессов недоступна"));

        var result = await coordinator.RestoreAsync();

        Assert.Equal(RestoreOutcome.BrowserStillRunning, result.Outcome);
        Assert.True(result.IsolationPreserved);
        Assert.Equal(0, calls);
    }

    [Fact]
    public async Task UnknownLiveness_CannotBeOverriddenByAnyCaller()
    {
        var calls = 0;
        var coordinator = Create(_ =>
        {
            Interlocked.Increment(ref calls);
            return Task.CompletedTask;
        }, BrowserLivenessReport.Unknown("профиль неизвестен"));

        // There is no parameter that relaxes the rule: every entry point refuses Unknown.
        var result = await coordinator.RestoreAsync();
        var stale = await coordinator.RestoreStaleAsync(
            () => BrowserLivenessReport.Unknown("профиль неизвестен"));

        Assert.Equal(RestoreOutcome.BrowserStillRunning, result.Outcome);
        Assert.Equal(RestoreOutcome.BrowserStillRunning, stale.Outcome);
        Assert.True(result.IsolationPreserved);
        Assert.True(stale.IsolationPreserved);
        Assert.Equal(0, calls);
    }

    [Fact]
    public async Task ProvenAlive_CannotBeOverridden()
    {
        var calls = 0;
        var coordinator = Create(_ =>
        {
            Interlocked.Increment(ref calls);
            return Task.CompletedTask;
        }, BrowserLivenessReport.Alive([4242]));

        var result = await coordinator.RestoreAsync();
        var stale = await coordinator.RestoreStaleAsync(
            () => BrowserLivenessReport.Alive([4242]));

        Assert.Equal(RestoreOutcome.BrowserStillRunning, result.Outcome);
        Assert.Equal(RestoreOutcome.BrowserStillRunning, stale.Outcome);
        Assert.True(result.IsolationPreserved);
        Assert.True(stale.IsolationPreserved);
        Assert.Equal(0, calls);
    }

    /// <summary>
    /// Stale rules from a previous run may be removed only when a fresh sample proves that the
    /// executable recorded in the journal is gone. This keeps reboots recoverable without
    /// turning the manual button into a way around the liveness check.
    /// </summary>
    [Fact]
    public async Task StaleRecovery_WithProvenExit_RestoresOnce()
    {
        var calls = 0;
        var coordinator = Create(_ =>
        {
            Interlocked.Increment(ref calls);
            return Task.CompletedTask;
        }, BrowserLivenessReport.Unknown("профиль неизвестен"));

        var first = await coordinator.RestoreStaleAsync(() => BrowserLivenessReport.Exited());
        var second = await coordinator.RestoreStaleAsync(() => BrowserLivenessReport.Exited());

        Assert.Equal(RestoreOutcome.Restored, first.Outcome);
        Assert.Equal(RestoreOutcome.NothingToDo, second.Outcome);
        Assert.Equal(1, calls);
    }

    /// <summary>
    /// A recovery probe that cannot prove exit must not reach the elevated helper at all.
    /// </summary>
    [Fact]
    public async Task StaleRecovery_Unknown_DoesNotElevate()
    {
        var calls = 0;
        var coordinator = Create(_ =>
        {
            Interlocked.Increment(ref calls);
            return Task.CompletedTask;
        }, BrowserLivenessReport.Unknown("профиль неизвестен"));

        var result = await coordinator.RestoreStaleAsync(
            () => BrowserLivenessReport.Unknown("журнал без исполняемого файла"));

        Assert.Equal(RestoreOutcome.BrowserStillRunning, result.Outcome);
        Assert.True(result.IsolationPreserved);
        Assert.Equal(0, calls);
    }

    [Fact]
    public async Task DeclinedElevation_KeepsIsolation_AndIsRetryable()
    {
        var calls = 0;
        var coordinator = Create(_ =>
        {
            Interlocked.Increment(ref calls);
            throw new IsolationException("Запрос прав администратора отклонён.");
        }, BrowserLivenessReport.Exited());

        var first = await coordinator.RestoreAsync();

        Assert.Equal(RestoreOutcome.Failed, first.Outcome);
        Assert.True(first.IsolationPreserved);
        Assert.True(first.NeedsManualRestore);
        Assert.False(coordinator.IsRestored);

        // A later explicit attempt is allowed, but nothing retried on its own.
        var second = await coordinator.RestoreAsync();
        Assert.Equal(RestoreOutcome.Failed, second.Outcome);
        Assert.Equal(2, calls);
    }

    [Fact]
    public async Task SuccessfulRestore_IsIdempotent()
    {
        var calls = 0;
        var coordinator = Create(_ =>
        {
            Interlocked.Increment(ref calls);
            return Task.CompletedTask;
        }, BrowserLivenessReport.Exited());

        var first = await coordinator.RestoreAsync();
        var second = await coordinator.RestoreAsync();

        Assert.Equal(RestoreOutcome.Restored, first.Outcome);
        Assert.Equal(RestoreOutcome.NothingToDo, second.Outcome);
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task NothingApplied_DoesNotElevate()
    {
        var calls = 0;
        var coordinator = Create(_ =>
        {
            Interlocked.Increment(ref calls);
            return Task.CompletedTask;
        }, BrowserLivenessReport.Exited(), hasAppliedRules: false);

        var result = await coordinator.RestoreAsync();

        Assert.Equal(RestoreOutcome.NothingToDo, result.Outcome);
        Assert.Equal(0, calls);
    }

    [Fact]
    public async Task ConcurrentRestores_ElevateOnce()
    {
        // Two shutdown/restore paths racing must produce exactly one UAC prompt.
        var calls = 0;
        var started = new TaskCompletionSource();
        var release = new TaskCompletionSource();

        var coordinator = Create(async _ =>
        {
            Interlocked.Increment(ref calls);
            started.TrySetResult();
            await release.Task;
        }, BrowserLivenessReport.Exited());

        var first = coordinator.RestoreAsync();
        await started.Task;
        var second = coordinator.RestoreAsync();
        var third = coordinator.RestoreAsync();

        release.SetResult();
        var results = await Task.WhenAll(first, second, third);

        Assert.Equal(1, calls);
        Assert.Single(results, r => r.Outcome == RestoreOutcome.Restored);
        Assert.Equal(2, results.Count(r => r.Outcome == RestoreOutcome.NothingToDo));
    }

    [Fact]
    public async Task ConcurrentRestores_AfterDeclinedElevation_DoNotRetryInParallel()
    {
        var calls = 0;
        var gate = new SemaphoreSlim(0);

        var coordinator = Create(async _ =>
        {
            Interlocked.Increment(ref calls);
            gate.Release();
            await Task.Yield();
            throw new IsolationException("UAC отклонён.");
        }, BrowserLivenessReport.Exited());

        var first = coordinator.RestoreAsync();
        var second = coordinator.RestoreAsync();
        var results = await Task.WhenAll(first, second);

        // The second caller waits for the first attempt and then makes its own, but there is
        // never more than one outstanding elevation request.
        Assert.Equal(2, calls);
        Assert.All(results, r => Assert.Equal(RestoreOutcome.Failed, r.Outcome));
        Assert.All(results, r => Assert.True(r.IsolationPreserved));
    }

    [Fact]
    public async Task MarkApplied_AllowsRestoreAgain()
    {
        var calls = 0;
        var coordinator = Create(_ =>
        {
            Interlocked.Increment(ref calls);
            return Task.CompletedTask;
        }, BrowserLivenessReport.Exited());

        await coordinator.RestoreAsync();
        coordinator.MarkApplied();
        var second = await coordinator.RestoreAsync();

        Assert.Equal(RestoreOutcome.Restored, second.Outcome);
        Assert.Equal(2, calls);
    }

    [Fact]
    public async Task Cancellation_KeepsIsolation()
    {
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var coordinator = Create(
            token =>
            {
                token.ThrowIfCancellationRequested();
                return Task.CompletedTask;
            },
            BrowserLivenessReport.Exited());

        var result = await coordinator.RestoreAsync(cancellationToken: cts.Token);

        Assert.Equal(RestoreOutcome.Failed, result.Outcome);
        Assert.True(result.IsolationPreserved);
        Assert.False(coordinator.IsRestored);
    }

    [Fact]
    public async Task UnexpectedException_IsNotReportedAsRestored()
    {
        var coordinator = Create(
            _ => throw new IOException("журнал занят"),
            BrowserLivenessReport.Exited());

        await Assert.ThrowsAsync<IOException>(() => coordinator.RestoreAsync());
        Assert.False(coordinator.IsRestored);
    }
}
