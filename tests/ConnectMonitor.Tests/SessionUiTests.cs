using System;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using ConnectMonitor.Core;

namespace ConnectMonitor.Tests;

/// <summary>
/// The window's logic without the window: start and stop guards, the message queue, the
/// "sockets only" marker and the fact that a refused source never blocks Clear or Export.
/// </summary>
public sealed class SessionUiTests
{
    private static readonly DateTimeOffset SessionStart = new(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void StopIsRefusedWithoutASession()
    {
        using var controller = NewController(new FakeSockets(_ => Snapshot()), new FakeProcesses());

        TestAssert.IsFalse(controller.CanStop, "there is nothing to stop");
        TestAssert.IsTrue(controller.CanStart, "a session can be started");
        var message = controller.StopAsync(TimeSpan.FromSeconds(1)).GetAwaiter().GetResult();
        TestAssert.IsTrue(message.Contains("No session", StringComparison.Ordinal), "the refusal says why: " + message);
    }

    [Fact]
    public void StartRefusesASecondSession()
    {
        var traces = new List<FakeTrace>();
        using var controller = NewController(new FakeSockets(_ => Snapshot()), new FakeProcesses(), () =>
        {
            var trace = new FakeTrace();
            traces.Add(trace);
            return trace;
        });

        var first = controller.StartAsync("game.exe", TimeSpan.FromSeconds(1), true, true).GetAwaiter().GetResult();
        var second = controller.StartAsync("game.exe", TimeSpan.FromSeconds(1), true, true).GetAwaiter().GetResult();

        TestAssert.IsTrue(first.Started, "the first start runs");
        TestAssert.IsFalse(second.Started, "the second start is refused");
        TestAssert.IsTrue(second.Message.Contains("already running", StringComparison.Ordinal), "the refusal says why");
        TestAssert.AreEqual(1, traces.Count, "only one trace source was created");
        controller.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
    }

    [Fact]
    public void EmptyFilterAndBadIntervalAreRefusedBeforeAnyScan()
    {
        var processes = new FakeProcesses();
        using var controller = NewController(new FakeSockets(_ => Snapshot()), processes);

        var empty = controller.StartAsync("   ", TimeSpan.FromSeconds(1), true, true).GetAwaiter().GetResult();
        var fast = controller.StartAsync("game.exe", TimeSpan.FromSeconds(0.2), true, true).GetAwaiter().GetResult();
        var slow = controller.StartAsync("game.exe", TimeSpan.FromSeconds(90), true, true).GetAwaiter().GetResult();

        TestAssert.IsFalse(empty.Started, "an empty filter starts nothing");
        TestAssert.IsFalse(fast.Started, "an interval below the minimum starts nothing");
        TestAssert.IsFalse(slow.Started, "an interval above the maximum starts nothing");
        TestAssert.AreEqual(0, processes.Reads, "no scan is wasted on a refused request");
    }

    [Fact]
    public void MissingProcessesAreReported()
    {
        using var controller = NewController(new FakeSockets(_ => Snapshot()), new FakeProcesses(Array.Empty<ProcessRow>()));

        var result = controller.StartAsync("game.exe", TimeSpan.FromSeconds(1), true, true).GetAwaiter().GetResult();

        TestAssert.IsFalse(result.Started, "nothing to watch means no session");
        TestAssert.AreEqual("PIDs: not found", result.Message, "the window says the pid was not found");
        TestAssert.IsFalse(controller.IsRunning, "no session is running");
    }

    [Fact]
    public void NamesOfTheTargetsStayForTheLabelAfterAStop()
    {
        using var controller = NewController(new FakeSockets(_ => Snapshot()), new FakeProcesses(), () => new FakeTrace());
        controller.StartAsync("game.exe", TimeSpan.FromSeconds(1), true, true).GetAwaiter().GetResult();

        var names = controller.ProcessNames;
        TestAssert.IsTrue(names.ContainsKey(42), "the target pid has a name while the session runs");
        TestAssert.AreEqual("game.exe", names[42], "the name is the executable of the row");

        controller.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();

        var afterStop = controller.ProcessNames;
        TestAssert.IsTrue(afterStop.ContainsKey(42), "the label keeps the name after the stop");
        TestAssert.AreEqual("game.exe", afterStop[42], "the kept name is the same");

        controller.Clear();
        TestAssert.AreEqual(0, controller.ProcessNames.Count, "a clear leaves no names behind");
    }

    [Fact]
    public void RefusedTraceLeavesTheSocketsOnlyModeMarked()
    {
        using var controller = NewController(
            new FakeSockets(_ => Snapshot()),
            new FakeProcesses(),
            () => new FakeTrace { StartError = "StartTrace failed with code 5" });

        var result = controller.StartAsync("game.exe", TimeSpan.FromSeconds(1), true, true).GetAwaiter().GetResult();

        TestAssert.IsTrue(result.Started, "the snapshot-only session still runs");
        TestAssert.IsFalse(controller.EventsAvailable, "the window knows connection events are missing");
        TestAssert.IsNotNull(controller.EventsProblem, "the reason is kept");
        TestAssert.IsTrue(result.Message.Contains("sockets only", StringComparison.Ordinal), "the status names the mode");
        TestAssert.IsTrue(
            controller.Journal.Entries.Any(entry => entry.Text.StartsWith("Connection events unavailable:", StringComparison.Ordinal)),
            "the journal explains why the events are missing");
        controller.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
    }

    [Fact]
    public void TraceObservationReachesTheJournal()
    {
        var trace = new FakeTrace();
        using var controller = NewController(new FakeSockets(_ => Snapshot()), new FakeProcesses(), () => trace);
        controller.StartAsync("game.exe", TimeSpan.FromSeconds(1), true, true).GetAwaiter().GetResult();

        trace.Raise(Created(0xAA));
        trace.Raise(Refusal(0xAA));

        var line = WaitForLine(controller, "connect event, no local socket seen");
        TestAssert.IsTrue(line.Text.StartsWith("TCP  PID=42  -> 198.18.5.119:443", StringComparison.Ordinal), "the event line has the socket target: " + line.Text);
        controller.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
    }

    [Fact]
    public void RefusedSourceDoesNotBlockClearOrExport()
    {
        var sockets = new FakeSockets(_ => throw new SnapshotSourceException("TCP: table read failed with code 5", 5));
        using var controller = NewController(sockets, new FakeProcesses());
        controller.StartAsync("game.exe", TimeSpan.FromSeconds(1), true, true).GetAwaiter().GetResult();
        WaitForLine(controller, "table read failed");

        var path = Path.Combine(Path.GetTempPath(), "connectmonitor-ui-export-" + Guid.NewGuid().ToString("N") + ".txt");
        try
        {
            var written = controller.Export(path);
            TestAssert.AreEqual(path, written, "the export writes where the dialog asked");
            var text = File.ReadAllText(path, JournalExport.Utf8);
            TestAssert.IsTrue(text.Contains("Connection Monitor v5.2", StringComparison.Ordinal), "the export has its header");
            TestAssert.IsTrue(text.Contains("ERROR: socket snapshot:", StringComparison.Ordinal), "the export keeps the source error");

            controller.Clear();
            TestAssert.AreEqual(0, controller.Journal.Entries.Count, "a refused source does not block a clear");
            TestAssert.AreEqual(0, controller.DrainMessages().Count, "the cleared lines do not come back from the queue");
        }
        finally
        {
            File.Delete(path);
        }

        controller.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
    }

    [Fact]
    public void MessagesArriveOnceAndAsABatch()
    {
        using var controller = NewController(new FakeSockets(_ => Snapshot()), new FakeProcesses(), () => new FakeTrace());
        controller.StartAsync("game.exe", TimeSpan.FromSeconds(1), true, true).GetAwaiter().GetResult();

        var banner = controller.DrainMessages();
        TestAssert.AreEqual(2, banner.Count, "the session banner is one batch");
        TestAssert.AreEqual(0, controller.DrainMessages().Count, "a second drain returns nothing new");

        controller.Journal.AddInfo("one more line");
        var later = controller.DrainMessages();
        TestAssert.AreEqual(1, later.Count, "only the new line comes next");
        TestAssert.AreEqual("one more line", later[0].Text, "the line is the one that was added");

        controller.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
    }

    [Fact]
    public void FastStartStopDoesNotLeaveASecondSession()
    {
        var traces = new List<FakeTrace>();
        using var controller = NewController(new FakeSockets(_ => Snapshot()), new FakeProcesses(), () =>
        {
            var trace = new FakeTrace();
            traces.Add(trace);
            return trace;
        });

        for (var index = 0; index < 3; index++)
        {
            var started = controller.StartAsync("game.exe", TimeSpan.FromSeconds(1), true, true).GetAwaiter().GetResult();
            TestAssert.IsTrue(started.Started, "start " + index.ToString(System.Globalization.CultureInfo.InvariantCulture) + " runs");
            var stop = controller.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
            TestAssert.AreEqual("Stopped", stop, "the stop is clean");
            TestAssert.IsFalse(controller.IsRunning, "the session is gone before the next start");
        }

        TestAssert.AreEqual(3, traces.Count, "each start created exactly one trace source");
        TestAssert.IsTrue(traces.All(trace => trace.Stopped), "every trace source was stopped");
    }

    [Fact]
    public void RestartDropsUndrainedLines()
    {
        using var controller = NewController(new FakeSockets(_ => Snapshot()), new FakeProcesses(), () => new FakeTrace());
        controller.StartAsync("game.exe", TimeSpan.FromSeconds(1), true, true).GetAwaiter().GetResult();
        controller.Journal.AddInfo("a line of the first session");
        TestAssert.IsTrue(controller.DrainMessages().Count >= 3, "the first session lines were queued");

        controller.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        controller.StartAsync("game.exe", TimeSpan.FromSeconds(1), true, true).GetAwaiter().GetResult();
        var firstBatch = controller.DrainMessages();

        TestAssert.AreEqual(2, firstBatch.Count, "only the new banner is seen after a restart");
        TestAssert.IsTrue(firstBatch.All(entry => entry.Text.StartsWith("Session start:", StringComparison.Ordinal) || entry.Text.StartsWith("TCP states are confirmed", StringComparison.Ordinal)), "old lines are not shown again");
        controller.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
    }

    [Fact]
    public void FaultedTraceIsMarkedAsSocketsOnly()
    {
        var trace = new FakeTrace();
        using var controller = NewController(new FakeSockets(_ => Snapshot()), new FakeProcesses(), () => trace);
        controller.StartAsync("game.exe", TimeSpan.FromSeconds(1), true, true).GetAwaiter().GetResult();
        TestAssert.IsTrue(controller.EventsAvailable, "the events work before the fault");

        trace.RaiseFault("ProcessTrace stopped with code 2");

        TestAssert.IsFalse(controller.EventsAvailable, "a stopped trace is not reported as working");
        TestAssert.IsTrue(controller.EventsProblem!.Contains("stopped", StringComparison.Ordinal), "the reason names the stop");
        TestAssert.IsTrue(controller.Status.Contains("sockets only", StringComparison.Ordinal), "the status says the mode");
        TestAssert.IsTrue(
            controller.Journal.Entries.Any(entry => entry.Text.Contains("Connection events stopped:", StringComparison.Ordinal)),
            "the journal explains what happened");
        controller.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
    }

    [Fact]
    public void StopSharesOneBudgetBetweenTraceAndSession()
    {
        var sockets = new SlowSockets(TimeSpan.FromMilliseconds(400));
        using var controller = NewController(sockets, new FakeProcesses(), () => new FakeTrace { StopDelay = TimeSpan.FromMilliseconds(300) });
        controller.StartAsync("game.exe", TimeSpan.FromSeconds(1), true, true).GetAwaiter().GetResult();
        TestAssert.IsTrue(sockets.Started.Wait(TimeSpan.FromSeconds(5)), "the first read is in flight");

        var watch = System.Diagnostics.Stopwatch.StartNew();
        var message = controller.StopAsync(TimeSpan.FromMilliseconds(200)).GetAwaiter().GetResult();
        watch.Stop();

        TestAssert.IsTrue(watch.Elapsed < TimeSpan.FromMilliseconds(900), "the stop does not wait several timeouts: " + watch.ElapsedMilliseconds.ToString(System.Globalization.CultureInfo.InvariantCulture) + " ms");
        TestAssert.IsTrue(message.Contains("Stop failed", StringComparison.Ordinal), "the unfinished stop is reported: " + message);
        TestAssert.IsTrue(controller.IsRunning, "the session stays until it really stops");
        TestAssert.IsFalse(controller.EventsAvailable, "a failed stop does not keep claiming that events work");
        TestAssert.AreEqual(message, controller.Status, "the window shows the failed stop, not a plain Stopped");

        controller.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        TestAssert.IsFalse(controller.IsRunning, "the second stop finishes");
    }

    [Fact]
    public void UncleanTraceStopIsVisibleInTheStatusAndTheJournal()
    {
        var trace = new FakeTrace { StopCode = 7 };
        using var controller = NewController(new FakeSockets(_ => Snapshot()), new FakeProcesses(), () => trace);
        controller.StartAsync("game.exe", TimeSpan.FromSeconds(1), true, true).GetAwaiter().GetResult();

        var message = controller.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();

        TestAssert.IsTrue(message.Contains("did not stop cleanly", StringComparison.Ordinal), "the stop result names the problem: " + message);
        TestAssert.AreEqual(message, controller.Status, "the status keeps the problem instead of a plain Stopped");
        TestAssert.IsTrue(
            controller.Journal.Entries.Any(entry => entry.Text.Contains("Connection events did not stop cleanly", StringComparison.Ordinal)),
            "the journal keeps the problem too");
    }

    [Fact]
    public void StatisticsUseTheCurrentTargetsAndShowTheLimit()
    {
        var rows = new Func<int, IReadOnlyList<ProcessRow>>(call => new[]
        {
            new ProcessRow(call < 3 ? 42 : 43, 1, "game.exe", @"C:\game.exe", SessionStart),
        });
        var sockets = new FakeSockets(_ => Snapshot(Row(43)));
        using var controller = NewController(sockets, new FakeProcesses(rows), () => new FakeTrace());
        controller.StartAsync("game.exe", TimeSpan.FromSeconds(1), true, true).GetAwaiter().GetResult();
        WaitForLine(controller, "TCP  PID=43 ");

        var text = controller.StatisticsText;
        TestAssert.IsTrue(text.Contains("(target: 1)", StringComparison.Ordinal), "the target count is the current scan: " + text);
        TestAssert.IsTrue(controller.SeenTargetPids.Count == 2, "the export still names both pids seen");
        controller.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();

        var afterStop = controller.StatisticsText;
        TestAssert.IsTrue(afterStop.Contains("| Active now: 1", StringComparison.Ordinal), "the last active count survives the stop: " + afterStop);
        TestAssert.IsTrue(afterStop.Contains("| PIDs: 1 (target: 1)", StringComparison.Ordinal), "the last pid counts survive the stop: " + afterStop);
        TestAssert.AreEqual(1, controller.TargetPids.Count, "the pid label keeps the last scan");

        var path = Path.Combine(Path.GetTempPath(), "connectmonitor-ui-stats-" + Guid.NewGuid().ToString("N") + ".txt");
        try
        {
            controller.Export(path);
            var export = File.ReadAllText(path, JournalExport.Utf8);
            TestAssert.IsTrue(export.Contains("Active at export: 1", StringComparison.Ordinal), "the export keeps the last active count");
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void SecondScanIsRefusedWhileOneIsRunning()
    {
        var processes = new FakeProcesses(_ => new[] { new ProcessRow(42, 1, "game.exe", @"C:\game.exe", SessionStart) }, TimeSpan.FromMilliseconds(300));
        using var controller = NewController(new FakeSockets(_ => Snapshot()), processes);

        var first = controller.ScanProcessesAsync(TimeSpan.FromSeconds(5));
        Thread.Sleep(50);
        var second = controller.ScanProcessesAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();

        TestAssert.IsFalse(second.Ok, "a second scan does not start behind the first");
        TestAssert.IsTrue(second.Error!.Contains("already running", StringComparison.Ordinal), "the refusal says why");
        TestAssert.IsTrue(first.GetAwaiter().GetResult().Ok, "the first scan still finishes");
    }

    [Fact]
    public void SlowScanIsReportedAsATimeout()
    {
        var processes = new FakeProcesses(_ => new[] { new ProcessRow(42, 1, "game.exe", @"C:\game.exe", SessionStart) }, TimeSpan.FromMilliseconds(300));
        using var controller = NewController(new FakeSockets(_ => Snapshot()), processes);

        var scan = controller.ScanProcessesAsync(TimeSpan.FromMilliseconds(50)).GetAwaiter().GetResult();

        TestAssert.IsFalse(scan.Ok, "a scan that takes too long is not a success");
        TestAssert.IsTrue(scan.Error!.Contains("longer than", StringComparison.Ordinal), "the error says the scan timed out");
    }

    [Fact]
    public void FaultDuringStartIsNotOverwritten()
    {
        using var controller = NewController(
            new FakeSockets(_ => Snapshot()),
            new FakeProcesses(),
            () => new FakeTrace { StartFault = "ProcessTrace stopped immediately" });

        var result = controller.StartAsync("game.exe", TimeSpan.FromSeconds(1), true, true).GetAwaiter().GetResult();

        TestAssert.IsTrue(result.Started, "the session runs");
        TestAssert.IsFalse(controller.EventsAvailable, "a fault during Start is not overwritten with a working state");
        TestAssert.IsTrue(controller.EventsProblem!.Contains("immediately", StringComparison.Ordinal), "the original reason is kept: " + controller.EventsProblem);
        TestAssert.IsTrue(result.Message.Contains("sockets only", StringComparison.Ordinal), "the window is told the mode");
        controller.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
    }

    [Fact]
    public void StartIsRefusedWhileAScanIsInFlight()
    {
        var processes = new FakeProcesses(_ => new[] { new ProcessRow(42, 1, "game.exe", @"C:\game.exe", SessionStart) }, TimeSpan.FromMilliseconds(300));
        using var controller = NewController(new FakeSockets(_ => Snapshot()), processes);
        var scan = controller.ScanProcessesAsync(TimeSpan.FromSeconds(5));
        Thread.Sleep(50);

        var result = controller.StartAsync("game.exe", TimeSpan.FromSeconds(1), true, true).GetAwaiter().GetResult();
        TestAssert.IsTrue(scan.GetAwaiter().GetResult().Ok, "the first scan finishes");

        TestAssert.IsFalse(result.Started, "a start does not scan behind a scan that is already running");
        TestAssert.IsTrue(result.Message.Contains("already running", StringComparison.Ordinal), "the refusal says why: " + result.Message);
    }

    [Fact]
    public void ClearZeroesTheStatisticsAndTheExportHeader()
    {
        using var controller = NewController(new FakeSockets(_ => Snapshot(Row(42))), new FakeProcesses(), () => new FakeTrace());
        controller.StartAsync("game.exe", TimeSpan.FromSeconds(1), true, true).GetAwaiter().GetResult();
        WaitForLine(controller, "127.0.0.1:5000");
        TestAssert.IsTrue(controller.StatisticsText.Contains("Active now: 1", StringComparison.Ordinal), "the connection is counted before the clear");
        controller.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();

        controller.Clear();

        var text = controller.StatisticsText;
        TestAssert.IsTrue(text.Contains("Active now: 0", StringComparison.Ordinal), "the cleared window starts with empty counters: " + text);
        TestAssert.IsTrue(text.Contains("PIDs: 0 (target: 0)", StringComparison.Ordinal), "the cleared window names no pids: " + text);
        TestAssert.AreEqual(0, controller.TargetPids.Count, "the pid label is empty after a clear");
        TestAssert.AreEqual(0, controller.SeenTargetPids.Count, "the export names no pids after a clear");

        var path = Path.Combine(Path.GetTempPath(), "connectmonitor-ui-clear-" + Guid.NewGuid().ToString("N") + ".txt");
        try
        {
            controller.Export(path);
            var export = File.ReadAllText(path, JournalExport.Utf8);
            TestAssert.IsTrue(export.Contains("Active at export: 0", StringComparison.Ordinal), "the export header follows the clear");
            TestAssert.IsTrue(export.Contains("Target PIDs seen: -", StringComparison.Ordinal), "the export names no pids after a clear");
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void SnapshotCopiesEveryLineAndLeavesNoQueuedDuplicates()
    {
        using var controller = NewController(new FakeSockets(_ => Snapshot()), new FakeProcesses(), () => new FakeTrace());
        controller.StartAsync("game.exe", TimeSpan.FromSeconds(1), true, true).GetAwaiter().GetResult();
        for (var index = 0; index < 2500; index++)
        {
            controller.Journal.AddInfo("line " + index.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }

        var entries = controller.TakeJournalSnapshot();

        TestAssert.IsTrue(entries.Count >= 2502, "the snapshot has more lines than one drain batch: " + entries.Count.ToString(System.Globalization.CultureInfo.InvariantCulture));
        TestAssert.AreEqual(0, controller.DrainMessages().Count, "no line stays queued after the snapshot");

        controller.Journal.AddInfo("after the snapshot");
        var next = controller.DrainMessages();
        TestAssert.AreEqual(1, next.Count, "only the new line arrives as the next delta");
        TestAssert.AreEqual("after the snapshot", next[0].Text, "the delta is the new line");
        controller.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
    }

    [Fact]
    public void ConcurrentClearKeepsTheQueueAndTheJournalInStep()
    {
        using var controller = NewController(new FakeSockets(_ => Snapshot()), new FakeProcesses(), () => new FakeTrace());
        controller.StartAsync("game.exe", TimeSpan.FromSeconds(1), true, true).GetAwaiter().GetResult();

        var writer = Task.Run(() =>
        {
            for (var index = 0; index < 500; index++)
            {
                controller.Journal.AddInfo("line " + index.ToString(System.Globalization.CultureInfo.InvariantCulture));
            }
        });

        for (var index = 0; index < 50; index++)
        {
            controller.Clear();
        }

        writer.Wait();
        var queued = controller.DrainMessages(int.MaxValue);
        var journalLines = controller.Journal.Entries.Select(entry => entry.Text).ToList();
        TestAssert.IsTrue(
            queued.All(entry => journalLines.Contains(entry.Text)),
            "no queued line is missing from the journal after concurrent clears");

        controller.Clear();
        TestAssert.AreEqual(0, controller.Journal.Entries.Count, "the last clear empties the journal");
        TestAssert.AreEqual(0, controller.DrainMessages(int.MaxValue).Count, "the last clear empties the queue");
        controller.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
    }

    [Fact]
    public void StatisticsTextKeepsThePythonShape()
    {
        using var controller = NewController(new FakeSockets(_ => Snapshot(Row(42))), new FakeProcesses());
        controller.StartAsync("game.exe", TimeSpan.FromSeconds(1), true, true).GetAwaiter().GetResult();
        WaitForLine(controller, "127.0.0.1:5000");

        var text = controller.StatisticsText;
        TestAssert.IsTrue(text.StartsWith("Sockets: ", StringComparison.Ordinal), "the counters start with sockets: " + text);
        TestAssert.IsTrue(text.Contains("| UDP: ", StringComparison.Ordinal), "the counters include UDP");
        TestAssert.IsTrue(text.Contains("| Active now: 1", StringComparison.Ordinal), "the connected row counts as active");
        TestAssert.IsTrue(text.Contains("| PIDs: 1 (target: 1)", StringComparison.Ordinal), "the pid counters use the Python shape");

        controller.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
    }

    private static MonitorController NewController(
        ISocketSnapshotSource sockets,
        FakeProcesses processes,
        Func<IEtwSource>? traceFactory = null)
    {
        return new MonitorController(processes, sockets, traceFactory, () => SessionStart);
    }

    private static JournalEntry WaitForLine(MonitorController controller, string fragment)
    {
        var seen = new List<JournalEntry>();
        var deadline = Environment.TickCount64 + 5000;
        while (Environment.TickCount64 < deadline)
        {
            seen.AddRange(controller.DrainMessages());
            var match = seen.FirstOrDefault(entry => entry.Text.Contains(fragment, StringComparison.Ordinal));
            if (match != null)
            {
                return match;
            }

            Thread.Sleep(20);
        }

        throw new TestFailureException("timed out waiting for a line containing: " + fragment);
    }

    private static SocketSnapshot Snapshot(params TcpConnection[] rows)
    {
        return new SocketSnapshot(rows, Array.Empty<UdpEndpoint>(), null);
    }

    private static TcpConnection Row(int pid)
    {
        return new TcpConnection(pid, IPAddress.Parse("127.0.0.1"), 5000, IPAddress.Parse("198.18.5.119"), 443, TcpConnectionState.Established);
    }

    private static EtwObservation Created(ulong endpoint)
    {
        return Observation(EtwObservationKind.SocketCreated, 1000, endpoint, owner: 42);
    }

    private static EtwObservation Refusal(ulong endpoint)
    {
        return Observation(EtwObservationKind.ConnectAttempt, 1018, endpoint, status: 0xC0000236, address: Sockaddr("198.18.5.119", 443));
    }

    private static EtwObservation Observation(
        EtwObservationKind kind,
        int eventId,
        ulong? endpoint,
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

    private sealed class FakeProcesses : IProcessSnapshotSource
    {
        private readonly Func<int, IReadOnlyList<ProcessRow>> _next;
        private int _reads;

        public FakeProcesses(IReadOnlyList<ProcessRow>? rows = null)
        {
            var fixedRows = rows ?? new[] { new ProcessRow(42, 1, "game.exe", @"C:\game.exe", SessionStart) };
            _next = _ => fixedRows;
        }

        public FakeProcesses(Func<int, IReadOnlyList<ProcessRow>> next, TimeSpan? delay = null)
        {
            _next = next;
            Delay = delay;
        }

        public TimeSpan? Delay { get; }

        public int Reads => Volatile.Read(ref _reads);

        public async Task<IReadOnlyList<ProcessRow>> ReadAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var call = Interlocked.Increment(ref _reads);
            if (Delay.HasValue)
            {
                await Task.Delay(Delay.Value, cancellationToken);
            }

            return _next(call);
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

    /// <summary>A socket source that ignores cancellation for a while, like a native table call.</summary>
    private sealed class SlowSockets : ISocketSnapshotSource
    {
        private readonly TimeSpan _delay;
        private readonly ManualResetEventSlim _started = new(false);

        public SlowSockets(TimeSpan delay)
        {
            _delay = delay;
        }

        public ManualResetEventSlim Started => _started;

        public Task<SocketSnapshot> ReadAsync(bool includeUdp, CancellationToken cancellationToken)
        {
            _started.Set();
            Thread.Sleep(_delay);
            return Task.FromResult(new SocketSnapshot(Array.Empty<TcpConnection>(), Array.Empty<UdpEndpoint>(), null));
        }
    }

    private sealed class FakeTrace : IEtwSource
    {
        private readonly ConcurrentQueue<EtwObservation> _pending = new();
        private int _stopped;

        public event Action<EtwObservation>? Observation;

        public event Action<string>? Faulted;

        /// <summary>When set, Start throws with this message, like a refused trace session.</summary>
        public string? StartError { get; init; }

        /// <summary>When set, Start reports this fault before it returns.</summary>
        public string? StartFault { get; init; }

        public bool IsRunning { get; private set; }

        public bool Stopped => Volatile.Read(ref _stopped) == 1;

        public void Start()
        {
            if (StartError != null)
            {
                throw new InvalidOperationException(StartError);
            }

            IsRunning = true;
            RaisePending();
            if (StartFault != null)
            {
                Faulted?.Invoke(StartFault);
            }
        }

        public void Raise(EtwObservation observation)
        {
            if (IsRunning)
            {
                Observation?.Invoke(observation);
                return;
            }

            _pending.Enqueue(observation);
        }

        public void RaiseFault(string message)
        {
            Faulted?.Invoke(message);
        }

        /// <summary>Code returned by Stop; a non-zero value means the source did not stop cleanly.</summary>
        public int StopCode { get; init; }

        /// <summary>How long Stop takes, to test the shared stop budget.</summary>
        public TimeSpan StopDelay { get; init; }

        public int Stop(TimeSpan timeout)
        {
            if (StopDelay > TimeSpan.Zero)
            {
                Thread.Sleep(StopDelay);
            }

            IsRunning = false;
            Interlocked.Exchange(ref _stopped, 1);
            return StopCode;
        }

        public TraceLostCounters? ReadLostStatistics()
        {
            return null;
        }

        public void Dispose()
        {
        }

        private void RaisePending()
        {
            while (_pending.TryDequeue(out var observation))
            {
                Observation?.Invoke(observation);
            }
        }
    }
}
