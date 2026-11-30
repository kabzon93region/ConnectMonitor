using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using ConnectMonitor.Core;

namespace ConnectMonitor.Tests;

/// <summary>
/// The poll wrapper: one poll in flight, a caller-side timeout that is not a source
/// failure, and a late result that is never attributed to the next poll.
/// </summary>
public sealed class PumpTests
{
    [Fact]
    public void PumpReportsTimeoutWithoutClaimingTheCallStopped()
    {
        var pump = new SnapshotPump<List<int>>();
        var pending = new TaskCompletionSource<List<int>>();

        var result = pump.PollAsync(() => pending.Task, TimeSpan.FromMilliseconds(50)).GetAwaiter().GetResult();

        TestAssert.AreEqual(PollOutcome.TimedOut, result.Outcome, "a late source is a timeout, not a failure");
        TestAssert.IsNull(result.Value, "a timeout carries no value");
        TestAssert.IsNotNull(result.Message, "the timeout says what happened");
        TestAssert.IsTrue(
            result.Message!.Contains("keeps running", StringComparison.OrdinalIgnoreCase),
            "the message says the call was not interrupted");

        pending.SetResult(new List<int> { 1 });
    }

    [Fact]
    public void PumpRefusesSecondPollWhileTheFirstIsInFlight()
    {
        var pump = new SnapshotPump<List<int>>();
        var pending = new TaskCompletionSource<List<int>>();

        var first = pump.PollAsync(() => pending.Task, TimeSpan.FromSeconds(30));
        var second = pump.PollAsync(() => Task.FromResult(new List<int> { 2 }), TimeSpan.FromSeconds(1)).GetAwaiter().GetResult();

        TestAssert.AreEqual(PollOutcome.Busy, second.Outcome, "a second poll is refused while the first runs");
        TestAssert.IsNull(second.Value, "a busy poll carries no value");

        pending.SetResult(new List<int> { 1 });
        var firstResult = first.GetAwaiter().GetResult();
        TestAssert.AreEqual(PollOutcome.Completed, firstResult.Outcome, "the first poll completes");
        TestAssert.AreEqual(1, firstResult.Value![0], "the first poll keeps its own result");

        var third = pump.PollAsync(() => Task.FromResult(new List<int> { 3 }), TimeSpan.FromSeconds(1)).GetAwaiter().GetResult();
        TestAssert.AreEqual(PollOutcome.Completed, third.Outcome, "the gate is released when the call really finished");
        TestAssert.AreEqual(3, third.Value![0], "the next poll gets the new result");
    }

    [Fact]
    public void PumpReportsSourceFailureAsFailure()
    {
        var pump = new SnapshotPump<List<int>>();

        var result = pump.PollAsync(
            () => Task.FromException<List<int>>(new SnapshotSourceException("table read failed with code 5", 5)),
            TimeSpan.FromSeconds(1)).GetAwaiter().GetResult();

        TestAssert.AreEqual(PollOutcome.Failed, result.Outcome, "a failed source is a failure, not a timeout");
        TestAssert.IsTrue(result.Message!.Contains("code 5", StringComparison.Ordinal), "the failure keeps the reason");
    }

    [Fact]
    public void TimedOutPollKeepsTheGateClosedUntilTheSourceFinishes()
    {
        var pump = new SnapshotPump<List<int>>();
        var pending = new TaskCompletionSource<List<int>>();

        var timedOut = pump.PollAsync(() => pending.Task, TimeSpan.FromMilliseconds(30)).GetAwaiter().GetResult();
        TestAssert.AreEqual(PollOutcome.TimedOut, timedOut.Outcome, "the caller stopped waiting");

        var busy = pump.PollAsync(() => Task.FromResult(new List<int> { 4 }), TimeSpan.FromSeconds(1)).GetAwaiter().GetResult();
        TestAssert.AreEqual(PollOutcome.Busy, busy.Outcome, "the timed-out call still owns the source");

        pending.SetResult(new List<int> { 5 });
        Thread.Sleep(20);
        var next = pump.PollAsync(() => Task.FromResult(new List<int> { 6 }), TimeSpan.FromSeconds(1)).GetAwaiter().GetResult();
        TestAssert.AreEqual(PollOutcome.Completed, next.Outcome, "after the late call finished the source is free again");
    }
}
