using System;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;

namespace ConnectMonitor.Core;

/// <summary>How one poll of a data source ended.</summary>
public enum PollOutcome
{
    /// <summary>The source answered.</summary>
    Completed,

    /// <summary>The caller stopped waiting; the native call itself was not interrupted.</summary>
    TimedOut,

    /// <summary>A previous poll of the same source is still in flight.</summary>
    Busy,

    /// <summary>The source failed and said why.</summary>
    Failed,
}

/// <summary>Result of one poll: a wait timeout is not a source failure and not an empty answer.</summary>
public sealed record PollResult<T>(PollOutcome Outcome, T? Value, string? Message, Exception? Error)
    where T : class
{
    public bool IsCompleted => Outcome == PollOutcome.Completed;
}

/// <summary>
/// Runs polls of one source with two guarantees required by the journal: never more than
/// one poll in flight, and a caller-side timeout that is reported as "stopped waiting"
/// instead of being passed off as a native failure or as an empty result.
///
/// The gate is released when the native call really finishes, because a timed-out call
/// keeps running: its late result is dropped, not attributed to a later poll.
/// </summary>
public sealed class SnapshotPump<T>
    where T : class
{
    private readonly PollGate _gate = new();

    public async Task<PollResult<T>> PollAsync(Func<Task<T>> read, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        if (read == null)
        {
            throw new ArgumentNullException(nameof(read));
        }

        if (timeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(timeout), "the timeout must be positive");
        }

        if (!_gate.TryEnter())
        {
            return new PollResult<T>(PollOutcome.Busy, null, "a previous poll of this source is still in flight", null);
        }

        Task<T> work;
        try
        {
            work = read() ?? throw new InvalidOperationException("the source returned no task");
        }
        catch (Exception exception)
        {
            _gate.Exit();
            return new PollResult<T>(PollOutcome.Failed, null, exception.Message, exception);
        }

        _ = work.ContinueWith(
            _ => _gate.Exit(),
            CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);

        var delay = Task.Delay(timeout, cancellationToken);
        var finished = await Task.WhenAny(work, delay).ConfigureAwait(false);
        if (finished != work)
        {
            return new PollResult<T>(
                PollOutcome.TimedOut,
                null,
                string.Format(
                    CultureInfo.InvariantCulture,
                    "no answer within {0:0} ms; the call keeps running in the source and its late result is dropped",
                    timeout.TotalMilliseconds),
                null);
        }

        try
        {
            return new PollResult<T>(PollOutcome.Completed, await work.ConfigureAwait(false), null, null);
        }
        catch (OperationCanceledException)
        {
            return new PollResult<T>(PollOutcome.TimedOut, null, "the poll was cancelled", null);
        }
        catch (SnapshotSourceException exception)
        {
            return new PollResult<T>(PollOutcome.Failed, null, exception.Message, exception);
        }
        catch (Exception exception)
        {
            return new PollResult<T>(PollOutcome.Failed, null, exception.Message, exception);
        }
    }
}
