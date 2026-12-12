using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using ConnectMonitor.Core;

namespace ConnectMonitor.Tests;

/// <summary>
/// Session start, stop, the event queue, the loss counters and the per-cycle process scan.
/// These cases pin the promises the window relies on: one session at a time, a stop that
/// finishes or says why not, a drop that is counted and never shown as a connection result,
/// and a target that is found again after it restarts.
/// </summary>
public sealed class SessionTests
{
    private static readonly DateTimeOffset SessionStart = new(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void SecondStartIsRefusedWhileTheFirstRuns()
    {
        var journal = new Journal(clock: () => SessionStart);
        var session = NewSession(journal, new Diagnostics(), new FakeSockets(_ => Snapshot()));

        var first = session.Start(Request());
        var second = session.Start(Request());

        TestAssert.IsTrue(first.Started, "the first start runs");
        TestAssert.IsFalse(second.Started, "the second start is refused");
        TestAssert.AreEqual(SessionStartStatus.AlreadyRunning, second.Status, "the refusal names the reason");
        TestAssert.AreEqual(0, second.Banner.Count, "a refusal writes no banner");
        TestAssert.AreEqual(2, journal.Entries.Count, "only the first banner is in the journal");

        session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        session.Dispose();
    }

    [Fact]
    public void StopFinishesInsideTheTimeoutAndAllowsRestart()
    {
        var journal = new Journal(clock: () => SessionStart);
        var session = NewSession(journal, new Diagnostics(), new FakeSockets(_ => Snapshot()));
        session.Start(Request());

        WaitUntil(() => session.Cycles >= 1, "a cycle finished");
        var stop = session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();

        TestAssert.IsTrue(stop.Stopped, "the stop finished");
        TestAssert.IsNull(stop.Error, "a finished stop has no error");
        TestAssert.IsFalse(session.IsRunning, "the session is no longer running");
        TestAssert.IsTrue(session.Start(Request()).Started, "a new session can start after the stop");

        session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        session.Dispose();
    }

    [Fact]
    public void StopOnAnIdleSessionIsHarmless()
    {
        var session = NewSession(new Journal(), new Diagnostics(), new FakeSockets(_ => Snapshot()));

        var stop = session.StopAsync(TimeSpan.FromSeconds(1)).GetAwaiter().GetResult();

        TestAssert.IsTrue(stop.Stopped, "a stop without a session is not an error");
        session.Dispose();
    }

    [Fact]
    public void QueueDropsAreCountedAndNoLineAppearsForEventsThatWereDropped()
    {
        var journal = new Journal(clock: () => SessionStart);
        var diagnostics = new Diagnostics();
        var sockets = new FakeSockets(_ =>
        {
            Thread.Sleep(400);
            return Snapshot();
        });
        var session = NewSession(journal, diagnostics, sockets, queueCapacity: 4);
        session.Start(Request());

        for (var index = 0; index < 12; index++)
        {
            session.TryEnqueue(Created((ulong)(0x100 + index)));
            session.TryEnqueue(Refusal((ulong)(0x100 + index)));
        }

        WaitUntil(() => session.Cycles >= 1, "the stalled cycle finished");
        session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();

        var snapshot = session.Diagnostics;
        TestAssert.IsTrue(snapshot.QueueDrops >= 15, "24 events with room for 4 leave at least 15 drops");
        TestAssert.IsNull(snapshot.EventCounters, "a queue drop is not a system loss");
        TestAssert.IsTrue(
            snapshot.ToLines().Any(line => line.StartsWith("Journal queue drops:", StringComparison.Ordinal) && line != "Journal queue drops: 0"),
            "the diagnostics name the drops");
        TestAssert.IsTrue(
            snapshot.ToLines().Any(line => line.Contains("not a connection result", StringComparison.Ordinal)),
            "the diagnostics say a drop is not a connection result");

        var refusals = journal.Entries.Count(entry => entry.Text.Contains("connect event, no local socket seen", StringComparison.Ordinal));
        TestAssert.IsTrue(refusals <= 2, "only the kept events can become lines, and a drop adds none: " + refusals.ToString(System.Globalization.CultureInfo.InvariantCulture));
        session.Dispose();
    }

    [Fact]
    public void RefusalWithoutASeenSocketCreationIsNotALine()
    {
        var journal = new Journal(clock: () => SessionStart);
        var session = NewSession(journal, new Diagnostics(), new FakeSockets(_ => Snapshot()));
        session.Start(Request());

        session.TryEnqueue(Refusal(0xAA));
        session.TryEnqueue(Refusal(0xBB));
        WaitUntil(() => session.PendingEvents == 0 && session.Cycles >= 2, "both refusals were drained");

        TestAssert.IsFalse(
            journal.Entries.Any(entry => entry.Text.Contains("refused", StringComparison.Ordinal)),
            "a refusal whose socket creation was not seen has no owner and no line");

        session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        session.Dispose();
    }

    [Fact]
    public void StopThatMissesItsTimeoutKeepsTheSessionAndReportsWhy()
    {
        var journal = new Journal(clock: () => SessionStart);
        var sockets = new StubbornSockets();
        var session = NewSession(journal, new Diagnostics(), sockets);
        session.Start(Request());
        TestAssert.IsTrue(sockets.Started.Wait(TimeSpan.FromSeconds(5)), "the first read began");

        var stop = session.StopAsync(TimeSpan.FromMilliseconds(50)).GetAwaiter().GetResult();

        TestAssert.IsFalse(stop.Stopped, "a stop that waited out its timeout did not stop the session");
        TestAssert.IsNotNull(stop.Error, "the timed out stop names the reason");
        TestAssert.IsTrue(stop.Error!.Contains("timed out", StringComparison.Ordinal), "the error says the stop timed out");
        TestAssert.IsTrue(session.IsRunning, "the session is still running after a timed out stop");
        TestAssert.AreEqual(SessionStartStatus.AlreadyRunning, session.Start(Request()).Status, "a second session cannot start over the unfinished one");

        var cleanup = session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        TestAssert.IsTrue(cleanup.Stopped, "the next stop finishes once the poll returns");
        TestAssert.IsFalse(session.IsRunning, "the session is gone after the second stop");
        session.Dispose();
    }

    [Fact]
    public void IntervalMustStayInsideTheDocumentedRange()
    {
        var session = NewSession(new Journal(), new Diagnostics(), new FakeSockets(_ => Snapshot()));

        TestAssert.Throws<ArgumentOutOfRangeException>(
            () => session.Start(Request() with { Interval = TimeSpan.FromMilliseconds(200) }),
            "200 ms is below the documented minimum");
        TestAssert.Throws<ArgumentOutOfRangeException>(
            () => session.Start(Request() with { Interval = TimeSpan.FromSeconds(61) }),
            "61 s is above the documented maximum");
        TestAssert.IsTrue(
            session.Start(Request() with { Interval = TimeSpan.FromSeconds(60) }).Started,
            "60 s is inside the range");

        session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        session.Dispose();
    }

    [Fact]
    public void PartialSnapshotFailureCountsOnlyTheFailedTable()
    {
        var journal = new Journal(clock: () => SessionStart);
        var row = Row(42, "198.18.5.119", 443, TcpConnectionState.Established);
        var sockets = new FakeSockets(_ => new SocketSnapshot(new[] { row }, Array.Empty<UdpEndpoint>(), "UDP: table read failed")
        {
            TcpFailed = false,
            UdpFailed = true,
        });
        var session = NewSession(journal, new Diagnostics(), sockets);
        session.Start(Request());
        WaitUntil(() => session.Cycles >= 1, "the partial snapshot was applied");

        var snapshot = session.Diagnostics;
        TestAssert.AreEqual(0L, snapshot.TcpFailures, "the TCP table was readable");
        TestAssert.AreEqual(1L, snapshot.UdpFailures, "the UDP table failure is counted for UDP only");
        TestAssert.IsTrue(
            journal.Entries.Any(entry => entry.Text.Contains("198.18.5.119:443", StringComparison.Ordinal)),
            "the readable TCP row is still a line");
        TestAssert.IsTrue(
            journal.Entries.Any(entry => entry.Kind == JournalKind.Error && entry.Text.Contains("UDP: table read failed", StringComparison.Ordinal)),
            "the failed table is an error line");

        session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        session.Dispose();
    }

    [Fact]
    public void SnapshotWithoutUdpCountsOnlyTheTcpTable()
    {
        var journal = new Journal(clock: () => SessionStart);
        // The source reports a UDP failure, but UDP was not requested: it must not be counted
        // and must not reach the journal.
        var sockets = new FakeSockets(_ => new SocketSnapshot(Array.Empty<TcpConnection>(), Array.Empty<UdpEndpoint>(), null)
        {
            TcpFailed = false,
            UdpFailed = true,
        });
        var session = NewSession(journal, new Diagnostics(), sockets);
        session.Start(Request() with { IncludeUdp = false });
        WaitUntil(() => session.Cycles >= 1, "the snapshot was applied");

        var snapshot = session.Diagnostics;
        TestAssert.AreEqual(1L, snapshot.TcpSnapshots, "an empty but readable TCP table is a success");
        TestAssert.AreEqual(0L, snapshot.TcpFailures, "the TCP table did not fail");
        TestAssert.AreEqual(0L, snapshot.UdpSnapshots, "the UDP table was not requested");
        TestAssert.AreEqual(0L, snapshot.UdpFailures, "a UDP failure is not counted when UDP was not requested");
        TestAssert.IsFalse(
            journal.Entries.Any(entry => entry.Kind == JournalKind.Error),
            "nothing is written about a table that was not requested");

        session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        session.Dispose();
    }

    [Fact]
    public void RestartStartsFromAnEmptyJournal()
    {
        var journal = new Journal(clock: () => SessionStart);
        var session = NewSession(journal, new Diagnostics(), new FakeSockets(_ => Snapshot()));
        session.Start(Request());
        journal.AddInfo("a line of the first session");
        session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();

        session.Start(Request());

        TestAssert.IsFalse(
            journal.Entries.Any(entry => entry.Text == "a line of the first session"),
            "the first session's lines are gone");
        TestAssert.AreEqual(2, journal.Entries.Count, "a new session starts with its own banner only");

        session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        session.Dispose();
    }

    [Fact]
    public void FirstNonZeroCounterIsALossNotABaseline()
    {
        var journal = new Journal(clock: () => SessionStart);
        var session = NewSession(journal, new Diagnostics(), new FakeSockets(_ => Snapshot()));
        session.Start(Request());

        session.TryEnqueue(Created(0xAA));
        WaitUntil(() => session.PendingEvents == 0 && session.Cycles >= 1, "the creation was bound");
        session.UpdateEventCounters(new TraceLostCounters(3, 0, 0));
        session.TryEnqueue(Refusal(0xAA));
        WaitUntil(() => session.PendingEvents == 0 && session.Cycles >= 2, "the refusal was drained");

        TestAssert.IsTrue(
            journal.Entries.Any(entry => entry.Text.StartsWith("Connection events lost:", StringComparison.Ordinal)),
            "a trace that is already lossy counts as a loss");
        TestAssert.IsFalse(
            journal.Entries.Any(entry => entry.Text.Contains("refused", StringComparison.Ordinal)),
            "an owner learned before the loss is not used");

        session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        session.Dispose();
    }

    [Fact]
    public void TraceLossResetsOwnersAndIsNamedApartFromQueueDrops()
    {
        var journal = new Journal(clock: () => SessionStart);
        var session = NewSession(journal, new Diagnostics(), new FakeSockets(_ => Snapshot()));
        session.Start(Request());

        session.TryEnqueue(Created(0xAA));
        session.TryEnqueue(Refusal(0xAA));
        WaitUntil(
            () => journal.Entries.Any(entry => entry.Text.Contains("refused", StringComparison.Ordinal)),
            "the refusal is a line");

        session.UpdateEventCounters(new TraceLostCounters(0, 0, 0));
        session.UpdateEventCounters(new TraceLostCounters(1, 0, 0));

        var lossLine = journal.Entries.LastOrDefault(entry => entry.Text.StartsWith("Connection events lost:", StringComparison.Ordinal));
        TestAssert.IsNotNull(lossLine, "the loss is a line of its own");
        TestAssert.IsTrue(lossLine!.Text.Contains("system lost=1", StringComparison.Ordinal), "the loss line names the system counter");
        TestAssert.AreEqual(0L, session.Diagnostics.QueueDrops, "a system loss is not a queue drop");

        session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        session.Dispose();
    }

    [Fact]
    public void LostEventsMakeAnOldEndpointOwnerUnusable()
    {
        var journal = new Journal(clock: () => SessionStart);
        var session = NewSession(journal, new Diagnostics(), new FakeSockets(_ => Snapshot()));
        session.Start(Request());

        session.TryEnqueue(Created(0xAA));
        WaitUntil(() => session.PendingEvents == 0 && session.Cycles >= 1, "the creation was bound");
        session.UpdateEventCounters(new TraceLostCounters(0, 0, 0));
        session.UpdateEventCounters(new TraceLostCounters(2, 0, 0));
        session.TryEnqueue(Refusal(0xAA));
        WaitUntil(() => session.PendingEvents == 0 && session.Cycles >= 2, "the refusal was drained");

        TestAssert.IsFalse(
            journal.Entries.Any(entry => entry.Text.Contains("refused", StringComparison.Ordinal)),
            "an owner learned before the loss is not used after it");

        session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        session.Dispose();
    }

    [Fact]
    public void SessionProvesTheNameFromTheProcessDnsQuery()
    {
        var journal = new Journal(clock: () => SessionStart);
        var proven = 0;
        var row = Row(42, "198.18.5.119", 443, TcpConnectionState.Established);
        var sockets = new FakeSockets(_ => Volatile.Read(ref proven) == 1 ? Snapshot(row) : Snapshot());
        var session = NewSession(journal, new Diagnostics(), sockets);
        session.Start(Request());

        session.TryEnqueue(Query("example.com"));
        session.TryEnqueue(Answer("example.com", "198.18.5.119"));
        WaitUntil(() => journal.Entries.Any(entry => entry.Kind == JournalKind.Target), "the query is a target line");
        Volatile.Write(ref proven, 1);

        WaitUntil(
            () => journal.Entries.Any(entry => entry.Text.Contains("(example.com)", StringComparison.Ordinal)),
            "the proven name is in the line");

        var line = journal.Entries.First(entry => entry.Text.Contains("(example.com)", StringComparison.Ordinal));
        TestAssert.AreEqual(
            "TCP  PID=42  -> 198.18.5.119:443 (example.com)  (local 127.0.0.1:5000)  connected",
            line.Text,
            "the snapshot line carries the proven name");

        session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        session.Dispose();
    }

    [Fact]
    public void SnapshotFailureIsALineAndTheSessionKeepsPolling()
    {
        var journal = new Journal(clock: () => SessionStart);
        var calls = 0;
        var sockets = new FakeSockets(_ =>
        {
            if (Interlocked.Increment(ref calls) == 1)
            {
                throw new SnapshotSourceException("TCP: table read failed with code 5", 5);
            }

            return Snapshot();
        });
        var session = NewSession(journal, new Diagnostics(), sockets);
        session.Start(Request());

        WaitUntil(() => session.Cycles >= 2, "the failing cycle did not stop the session");

        TestAssert.IsTrue(
            journal.Entries.Any(entry => entry.Kind == JournalKind.Error && entry.Text.Contains("table read failed", StringComparison.Ordinal)),
            "the failure is an error line");
        TestAssert.IsFalse(session.Diagnostics.HasLosses, "a source failure is not an event loss");
        TestAssert.AreEqual(1L, session.Diagnostics.TcpFailures, "the failed snapshot is counted");

        var stop = session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        TestAssert.IsTrue(stop.Stopped, "the session still stops after a failure");
        session.Dispose();
    }

    [Fact]
    public void ProcessScanFailureIsALineAndTheSessionKeepsPolling()
    {
        var journal = new Journal(clock: () => SessionStart);
        var processes = new FakeProcesses(call =>
        {
            if (call == 1)
            {
                throw new SnapshotSourceException("process scan failed: access denied", 5);
            }

            return FakeProcesses.Rows(42);
        });
        var session = NewSession(journal, new Diagnostics(), new FakeSockets(_ => Snapshot()), processes: processes);
        session.Start(Request());

        WaitUntil(() => session.Cycles >= 2, "the failing scan did not stop the session");

        TestAssert.IsTrue(
            journal.Entries.Any(entry => entry.Kind == JournalKind.Error && entry.Text.Contains("process scan", StringComparison.Ordinal)),
            "the scan failure is an error line");
        TestAssert.AreEqual(1L, session.Diagnostics.ProcessScanFailures, "the failed scan is counted");
        TestAssert.AreEqual(42, session.TargetPids[0], "the next scan found the target again");

        session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        session.Dispose();
    }

    [Fact]
    public void ARestartedTargetIsTrackedByTheNextScan()
    {
        var journal = new Journal(clock: () => SessionStart);
        var processes = new FakeProcesses(call => call < 3 ? FakeProcesses.Rows(42) : FakeProcesses.Rows(43));
        var sockets = new FakeSockets(_ => Snapshot(Row(43, "198.18.5.119", 443, TcpConnectionState.Established)));
        var session = NewSession(journal, new Diagnostics(), sockets, processes: processes);
        session.Start(Request());

        WaitUntil(
            () => journal.Entries.Any(entry => entry.Text.StartsWith("TCP  PID=43 ", StringComparison.Ordinal)),
            "the restarted target produces lines");

        TestAssert.IsTrue(session.TargetPids.Contains(43), "the new pid replaced the old one");
        TestAssert.IsFalse(session.TargetPids.Contains(42), "the old pid is no longer a target");
        TestAssert.IsTrue(session.SeenTargetPids.Contains(42) && session.SeenTargetPids.Contains(43), "the export keeps both pids seen");

        session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        session.Dispose();
    }

    [Fact]
    public void NamesOfTheTargetAndItsChildAreKept()
    {
        var journal = new Journal(clock: () => SessionStart);
        var rows = new[]
        {
            new ProcessRow(42, 1, "game.exe", @"C:\game.exe", SessionStart),
            new ProcessRow(43, 42, "worker.exe", @"C:\worker.exe", SessionStart),
        };
        var session = NewSession(journal, new Diagnostics(), new FakeSockets(_ => Snapshot()), processes: new FakeProcesses(_ => rows));
        session.Start(Request());
        WaitUntil(() => session.Cycles >= 1, "the first scan happened");

        var names = session.ProcessNames;
        TestAssert.AreEqual("game.exe", names[42], "the target carries its executable name");
        TestAssert.AreEqual("worker.exe", names[43], "the child carries its name too");

        session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        session.Dispose();
    }

    [Fact]
    public void WholeSnapshotFailureCountsEveryRequestedTable()
    {
        var journal = new Journal(clock: () => SessionStart);
        var sockets = new FakeSockets(_ => throw new SnapshotSourceException("TCP: failed; UDP: failed", 5));
        var session = NewSession(journal, new Diagnostics(), sockets);
        session.Start(Request());

        WaitUntil(() => session.Cycles >= 1, "the failing cycle completed");

        var snapshot = session.Diagnostics;
        TestAssert.AreEqual(1L, snapshot.TcpFailures, "the TCP table is counted as failed");
        TestAssert.AreEqual(1L, snapshot.UdpFailures, "the UDP table is counted as failed too, because it was requested");
        TestAssert.IsTrue(
            journal.Entries.Any(entry => entry.Kind == JournalKind.Error && entry.Text.Contains("UDP: failed", StringComparison.Ordinal)),
            "the source message is kept as an error line");

        session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        session.Dispose();
    }

    [Fact]
    public void AFailedScanAfterASuccessfulOneDropsTheOldTrack()
    {
        var journal = new Journal(clock: () => SessionStart);
        var processes = new FakeProcesses(call => call == 1 ? FakeProcesses.Rows(42) : throw new SnapshotSourceException("process scan failed: access denied", 5));
        var sockets = new FakeSockets(call => Snapshot(Row(42, "198.18.5.119", 443, call == 1 ? TcpConnectionState.SynSent : TcpConnectionState.Established)));
        var session = NewSession(journal, new Diagnostics(), sockets, processes: processes);
        session.Start(Request());

        WaitUntil(
            () => journal.Entries.Any(entry => entry.Text.Contains("attempting", StringComparison.Ordinal)),
            "the first cycle saw the attempt");
        WaitUntil(() => session.Cycles >= 3, "two failed scans happened");

        var lines = journal.Entries.Where(entry => entry.Text.StartsWith("TCP  PID=42 ", StringComparison.Ordinal)).ToList();
        TestAssert.AreEqual(1, lines.Count, "a failed scan leaves no tracked pid, so the later state change adds no line");
        TestAssert.IsFalse(lines[0].Text.Contains("(was ", StringComparison.Ordinal), "the only line is the first state");

        session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        session.Dispose();
    }

    [Fact]
    public void ClearEmptiesTheWindowTheSeenPidsAndTheProvenNames()
    {
        var journal = new Journal(clock: () => SessionStart);
        var row = Row(42, "198.18.5.119", 443, TcpConnectionState.Established);
        var sockets = new FakeSockets(_ => Snapshot(row));
        var session = NewSession(journal, new Diagnostics(), sockets);
        session.Start(Request());

        session.TryEnqueue(Query("example.com"));
        session.TryEnqueue(Answer("example.com", "198.18.5.119"));
        WaitUntil(() => journal.Entries.Any(entry => entry.Kind == JournalKind.Target), "the query is a target line");
        WaitUntil(() => journal.Entries.Any(entry => entry.Text.Contains("(example.com)", StringComparison.Ordinal)), "the name was proven");
        TestAssert.IsTrue(session.SeenTargetPids.Contains(42), "the pid was seen before the clear");
        session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();

        session.Clear();

        TestAssert.AreEqual(0, journal.Entries.Count, "the window is empty after a clear");
        TestAssert.AreEqual(0, session.SeenTargetPids.Count, "the export no longer names a pid of the cleared window");
        TestAssert.AreEqual(0, session.LastActive, "the active counter is cleared");
        TestAssert.AreEqual(0, session.TargetPids.Count, "the target set is cleared");
        TestAssert.AreEqual(0, session.TrackedPids.Count, "the tracked set is cleared");

        session.Dispose();
    }

    [Fact]
    public void AClearedSessionHasNoProvenNameLeft()
    {
        var journal = new Journal(clock: () => SessionStart);
        var row = Row(42, "198.18.5.119", 443, TcpConnectionState.Established);
        var sockets = new FakeSockets(_ => Snapshot(row));
        var session = NewSession(journal, new Diagnostics(), sockets);
        session.Start(Request());

        session.TryEnqueue(Query("example.com"));
        session.TryEnqueue(Answer("example.com", "198.18.5.119"));
        WaitUntil(() => journal.Entries.Any(entry => entry.Text.Contains("(example.com)", StringComparison.Ordinal)), "the name was proven");

        session.Clear();
        WaitUntil(
            () => journal.Entries.Any(entry => entry.Text.StartsWith("TCP  PID=42 ", StringComparison.Ordinal)),
            "the socket is reported again after the clear");
        TestAssert.IsFalse(
            journal.Entries.Any(entry => entry.Text.Contains("(example.com)", StringComparison.Ordinal)),
            "a name proven before the clear is not attached afterwards");

        var diagnostics = session.Diagnostics;
        TestAssert.IsTrue(diagnostics.EventCounters == null, "the clear does not invent trace counters");
        TestAssert.AreEqual(0L, diagnostics.QueueDrops, "the clear does not add drops");

        session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        session.Dispose();
    }

    [Fact]
    public void TwoWritersWithDifferentCountersKeepTheNewest()
    {
        var journal = new Journal(clock: () => SessionStart);
        var session = NewSession(journal, new Diagnostics(), new FakeSockets(_ => Snapshot()));
        session.Start(Request());

        Parallel.Invoke(
            () => session.UpdateEventCounters(new TraceLostCounters(1, 0, 0)),
            () => session.UpdateEventCounters(new TraceLostCounters(2, 0, 0)));

        TestAssert.AreEqual(2UL, session.Diagnostics.EventCounters!.SessionEventsLost, "the newest counters are kept");

        var reported = ReportedLosses(journal);
        TestAssert.IsTrue(reported.Count is >= 1 and <= 2, "the two reads produce one or two lines, never a rollback: " + reported.Count.ToString(System.Globalization.CultureInfo.InvariantCulture));
        for (var index = 1; index < reported.Count; index++)
        {
            TestAssert.IsTrue(reported[index] > reported[index - 1], "the reported losses only grow");
        }

        session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        session.Dispose();
    }

    [Fact]
    public void ManyCounterWritersStayInOrder()
    {
        var journal = new Journal(clock: () => SessionStart);
        var session = NewSession(journal, new Diagnostics(), new FakeSockets(_ => Snapshot()));
        session.Start(Request());

        var values = Enumerable.Range(1, 40).ToArray();
        var random = new Random(7);
        var shuffled = values.OrderBy(_ => random.Next()).ToArray();
        Parallel.ForEach(
            shuffled,
            new ParallelOptions { MaxDegreeOfParallelism = 8 },
            value => session.UpdateEventCounters(new TraceLostCounters((ulong)value, 0, 0)));

        TestAssert.AreEqual(40UL, session.Diagnostics.EventCounters!.SessionEventsLost, "the diagnostics end at the largest counters");

        session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();

        var reported = ReportedLosses(journal);
        TestAssert.IsTrue(reported.Count is >= 1 and <= 40, "some losses are reported: " + reported.Count.ToString(System.Globalization.CultureInfo.InvariantCulture));
        TestAssert.AreEqual(40UL, reported[^1], "the last reported loss is the largest one");
        for (var index = 1; index < reported.Count; index++)
        {
            TestAssert.IsTrue(reported[index] > reported[index - 1], "the reported losses only grow");
        }

        session.Dispose();
    }

    [Fact]
    public void LossLinesWaitForTheWindowAndTheStopCarriesTheTotal()
    {
        var now = SessionStart;
        var journal = new Journal(clock: () => now);
        var session = NewSession(journal, new Diagnostics(), new FakeSockets(_ => Snapshot()), clock: () => now);
        session.Start(Request());

        session.UpdateEventCounters(new TraceLostCounters(10, 0, 0));
        TestAssert.AreEqual(1, ReportedLosses(journal).Count, "the first loss is written at once");
        TestAssert.IsTrue(
            journal.Entries[^1].Text.Contains("socket owners from before the loss are not used", StringComparison.Ordinal),
            "the first line explains what the loss means: " + journal.Entries[^1].Text);

        for (var step = 1; step <= 5; step++)
        {
            now = now.AddSeconds(1);
            session.UpdateEventCounters(new TraceLostCounters((ulong)(10 + step), 0, 0));
        }

        TestAssert.AreEqual(1, ReportedLosses(journal).Count, "the window keeps the following lines back");

        now = now.AddSeconds(10);
        session.UpdateEventCounters(new TraceLostCounters(20, 0, 0));

        var reported = ReportedLosses(journal);
        TestAssert.AreEqual(2, reported.Count, "the window lets one line through");
        TestAssert.AreEqual(20UL, reported[^1], "the line carries the running total");
        TestAssert.IsTrue(
            journal.Entries[^1].Text.Contains("(+10 since the previous line)", StringComparison.Ordinal),
            "the line carries the growth: " + journal.Entries[^1].Text);

        now = now.AddSeconds(1);
        session.UpdateEventCounters(new TraceLostCounters(30, 0, 0));
        TestAssert.AreEqual(2, ReportedLosses(journal).Count, "the next drop waits for the window again");

        session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();

        reported = ReportedLosses(journal);
        TestAssert.AreEqual(3, reported.Count, "the stop writes the drop the window held back");
        TestAssert.AreEqual(30UL, reported[^1], "the stop line carries the total");

        session.Dispose();
    }

    [Fact]
    public void AStaleCountersReadDoesNotRollBack()
    {
        var journal = new Journal(clock: () => SessionStart);
        var session = NewSession(journal, new Diagnostics(), new FakeSockets(_ => Snapshot()));
        session.Start(Request());

        session.UpdateEventCounters(new TraceLostCounters(5, 2, 0));
        session.UpdateEventCounters(new TraceLostCounters(6, 1, 0));

        TestAssert.AreEqual(5UL, session.Diagnostics.EventCounters!.SessionEventsLost, "a read with a smaller field is ignored as a whole");
        TestAssert.AreEqual(2UL, session.Diagnostics.EventCounters.SessionRealTimeBuffersLost, "the newer known value is kept");

        session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        session.Dispose();
    }

    [Fact]
    public void AnUnreadableCounterLeavesTheNotMeasuredStateOnceItIsRead()
    {
        var journal = new Journal(clock: () => SessionStart);
        var session = NewSession(journal, new Diagnostics(), new FakeSockets(_ => Snapshot()));
        session.Start(Request());

        session.UpdateEventCounters(new TraceLostCounters(5, 0, 0));
        session.UpdateEventCounters(null);
        TestAssert.IsNull(session.Diagnostics.EventCounters, "an unread counter is not a zero");

        session.UpdateEventCounters(new TraceLostCounters(5, 0, 0));

        TestAssert.IsNotNull(session.Diagnostics.EventCounters, "the diagnostics leave \"not measured\" when the counter is read again");
        TestAssert.AreEqual(5UL, session.Diagnostics.EventCounters!.SessionEventsLost, "the read value is the measured one");
        TestAssert.AreEqual(1, ReportedLosses(journal).Count, "the same counters are not a new loss");

        session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        session.Dispose();
    }

    private static List<ulong> ReportedLosses(Journal journal)
    {
        return journal.Entries
            .Where(entry => entry.Text.StartsWith("Connection events lost:", StringComparison.Ordinal))
            .Select(entry => entry.Text.Split("system lost=")[1].Split(' ')[0])
            .Select(text => ulong.Parse(text, System.Globalization.CultureInfo.InvariantCulture))
            .ToList();
    }

    [Fact]
    public void TwoWritersOfTheSameCountersProduceOneLossLine()
    {
        var journal = new Journal(clock: () => SessionStart);
        var session = NewSession(journal, new Diagnostics(), new FakeSockets(_ => Snapshot()));
        session.Start(Request());

        Parallel.Invoke(
            () => session.UpdateEventCounters(new TraceLostCounters(1, 0, 0)),
            () => session.UpdateEventCounters(new TraceLostCounters(1, 0, 0)));

        TestAssert.AreEqual(
            1,
            journal.Entries.Count(entry => entry.Text.StartsWith("Connection events lost:", StringComparison.Ordinal)),
            "the same counter read twice is one loss, not two");

        session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        session.Dispose();
    }

    [Fact]
    public void EventsAndLossesAndReadersDoNotBreakTheSession()
    {
        var journal = new Journal(clock: () => SessionStart);
        var session = NewSession(journal, new Diagnostics(), new FakeSockets(_ => Snapshot()), queueCapacity: 4096);
        session.Start(Request());
        Exception? failure = null;
        var done = 0;

        var producer = Task.Run(() =>
        {
            try
            {
                for (var index = 0; index < 200; index++)
                {
                    session.TryEnqueue(Created((ulong)(0x1000 + index)));
                    session.TryEnqueue(Refusal((ulong)(0x1000 + index)));
                    if (index % 10 == 0)
                    {
                        session.UpdateEventCounters(new TraceLostCounters((ulong)(index / 10), 0, 0));
                    }
                }
            }
            catch (Exception exception)
            {
                failure = exception;
            }
        });

        var reader = Task.Run(() =>
        {
            try
            {
                while (Volatile.Read(ref done) == 0)
                {
                    var entries = journal.Entries;
                    TestAssert.IsTrue(entries.All(entry => entry.Pid == null || entry.Pid == 42), "every line belongs to the tracked pid");
                    journal.BuildExport(new ExportContext("game.exe", session.SeenTargetPids, "start", "now", journal.Statistics(0, 1, 1)));
                }
            }
            catch (Exception exception)
            {
                failure = exception;
            }
        });

        producer.Wait();
        Volatile.Write(ref done, 1);
        reader.Wait();
        session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();

        TestAssert.IsNull(failure, "no producer or reader throws: " + failure?.Message);
        TestAssert.AreEqual(0L, session.Diagnostics.QueueDrops, "the queue had room for every event");
        TestAssert.IsTrue(journal.Entries.Count > 2, "the events and the loss lines reached the journal");
        TestAssert.IsTrue(
            journal.Entries.Any(entry => entry.Text.StartsWith("Connection events lost:", StringComparison.Ordinal)),
            "the growing counters were reported");
        session.Dispose();
    }

    [Fact]
    public void DiagnosticsSayNotMeasuredWithoutAnEventSource()
    {
        var lines = new Diagnostics().Snapshot().ToLines();

        TestAssert.IsTrue(
            lines.Any(line => line == "Trace loss: not measured (the event source is not attached)"),
            "an unread counter is not shown as zero");
        TestAssert.IsTrue(
            lines.Any(line => line.StartsWith("Sources: process scans 0", StringComparison.Ordinal)),
            "the source counters start at zero");
    }

    private static MonitorSession NewSession(
        Journal journal,
        Diagnostics diagnostics,
        ISocketSnapshotSource sockets,
        FakeProcesses? processes = null,
        int queueCapacity = 4096,
        Func<DateTimeOffset>? clock = null)
    {
        return new MonitorSession(
            journal,
            diagnostics,
            processes ?? new FakeProcesses(),
            sockets,
            clock: clock ?? (() => SessionStart),
            queueCapacity);
    }

    private static SessionRequest Request()
    {
        return new SessionRequest("game.exe", TimeSpan.FromMilliseconds(500), true, true);
    }

    private static SocketSnapshot Snapshot(params TcpConnection[] rows)
    {
        return new SocketSnapshot(rows, Array.Empty<UdpEndpoint>(), null);
    }

    private static TcpConnection Row(int pid, string remoteAddress, int remotePort, TcpConnectionState state)
    {
        return new TcpConnection(pid, IPAddress.Parse("127.0.0.1"), 5000, IPAddress.Parse(remoteAddress), remotePort, state);
    }

    private static EtwObservation Created(ulong endpoint)
    {
        return Observation(EtwObservationKind.SocketCreated, 1000, endpoint: endpoint, owner: 42);
    }

    private static EtwObservation Refusal(ulong endpoint)
    {
        return Observation(
            EtwObservationKind.ConnectAttempt,
            1018,
            endpoint: endpoint,
            status: 0xC0000236,
            address: Sockaddr("198.18.5.119", 443));
    }

    private static EtwObservation Query(string name)
    {
        return new EtwObservation
        {
            Kind = EtwObservationKind.DnsQuery,
            EventId = 3006,
            Version = 0,
            Level = 4,
            HeaderProcessId = 42,
            Timestamp = SessionStart.AddSeconds(1),
            QueryName = name,
            QueryTypeValue = 1,
        };
    }

    private static EtwObservation Answer(string name, string address)
    {
        return new EtwObservation
        {
            Kind = EtwObservationKind.DnsResponse,
            EventId = 3008,
            Version = 0,
            Level = 4,
            HeaderProcessId = 42,
            Timestamp = SessionStart.AddSeconds(1),
            QueryName = name,
            QueryResults = address,
            Status = 0,
        };
    }

    private static EtwObservation Observation(
        EtwObservationKind kind,
        int eventId,
        ulong? endpoint = null,
        int? owner = null,
        uint? status = null,
        byte[]? address = null)
    {
        return new EtwObservation
        {
            Kind = kind,
            EventId = eventId,
            Version = 0,
            Level = 4,
            HeaderProcessId = owner ?? 4,
            Timestamp = SessionStart.AddSeconds(1),
            EndpointId = endpoint,
            OwnerProcessId = owner,
            Status = status,
            Address = address,
        };
    }

    private static byte[] Sockaddr(string address, int port)
    {
        var buffer = new byte[16];
        BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(0, 2), 2);
        buffer[2] = (byte)(port >> 8);
        buffer[3] = (byte)(port & 0xFF);
        var parts = address.Split('.');
        for (var index = 0; index < 4; index++)
        {
            buffer[4 + index] = byte.Parse(parts[index], System.Globalization.CultureInfo.InvariantCulture);
        }

        return buffer;
    }

    private static void WaitUntil(Func<bool> condition, string what)
    {
        var deadline = Environment.TickCount64 + 5000;
        while (Environment.TickCount64 < deadline)
        {
            if (condition())
            {
                return;
            }

            Thread.Sleep(20);
        }

        throw new TestFailureException("timed out waiting until " + what);
    }

    private sealed class FakeProcesses : IProcessSnapshotSource
    {
        private readonly Func<int, IReadOnlyList<ProcessRow>> _next;
        private int _calls;

        public FakeProcesses(Func<int, IReadOnlyList<ProcessRow>>? next = null)
        {
            _next = next ?? (_ => Rows(42));
        }

        public static IReadOnlyList<ProcessRow> Rows(params int[] pids)
        {
            return pids
                .Select(pid => new ProcessRow(pid, 1, "game.exe", @"C:\game.exe", SessionStart))
                .ToArray();
        }

        public Task<IReadOnlyList<ProcessRow>> ReadAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(_next(Interlocked.Increment(ref _calls)));
        }
    }

    private sealed class FakeSockets : ISocketSnapshotSource
    {
        private readonly Func<int, SocketSnapshot> _next;
        private int _calls;

        public FakeSockets(Func<int, SocketSnapshot> next)
        {
            _next = next;
        }

        public Task<SocketSnapshot> ReadAsync(bool includeUdp, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(_next(Interlocked.Increment(ref _calls)));
        }
    }

    /// <summary>A source that ignores cancellation, like a native table call that cannot be interrupted.</summary>
    private sealed class StubbornSockets : ISocketSnapshotSource
    {
        private readonly ManualResetEventSlim _started = new(false);

        /// <summary>Set when the first read began, so the test can stop while it is in flight.</summary>
        public ManualResetEventSlim Started => _started;

        public Task<SocketSnapshot> ReadAsync(bool includeUdp, CancellationToken cancellationToken)
        {
            _started.Set();
            Thread.Sleep(400);
            return Task.FromResult(new SocketSnapshot(Array.Empty<TcpConnection>(), Array.Empty<UdpEndpoint>(), null));
        }
    }
}
