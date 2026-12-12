using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using ConnectMonitor.Core;

namespace ConnectMonitor.Tests;

/// <summary>
/// Journal text, repeat suppression, limits, export and diagnostics. The expected lines are
/// copied from the Python journal, so a difference here means the user sees a different line.
/// </summary>
public sealed class JournalTests
{
    private static readonly DateTimeOffset Started = new(2026, 11, 30, 15, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset At = Started.AddSeconds(5);

    [Fact]
    public void TcpLineHasTheExactUserVisibleText()
    {
        var journal = CreateJournal();
        journal.BeginSession("game.exe", TimeSpan.FromSeconds(1), includeChildren: true, includeUdp: true);

        journal.ApplySnapshot(Track(42), Snapshot(Tcp(42, "127.0.0.1", 50374, "198.18.5.119", 443, TcpConnectionState.Established), null), Names("198.18.5.119", "example.com"));

        var entry = journal.Entries.Last(item => item.Kind == JournalKind.New);
        TestAssert.AreEqual(
            "TCP  PID=42  -> 198.18.5.119:443 (example.com)  (local 127.0.0.1:50374)  connected",
            entry.Text,
            "the line keeps the Python format");
        TestAssert.AreEqual(42, entry.Pid, "the line keeps the pid");
        TestAssert.AreEqual("198.18.5.119", entry.Address, "the line keeps the address");
        TestAssert.AreEqual(443, entry.Port, "the line keeps the port");
        TestAssert.AreEqual("example.com", entry.Name, "the line keeps the proven name");
        TestAssert.AreEqual("connected", entry.State, "the line keeps the state");
    }

    [Fact]
    public void TcpLineWithoutNameHasNoBrackets()
    {
        var journal = CreateJournal();
        journal.BeginSession("game.exe", TimeSpan.FromSeconds(1), true, true);

        journal.ApplySnapshot(Track(42), Snapshot(Tcp(42, "127.0.0.1", 50374, "198.18.5.119", 443, TcpConnectionState.SynSent), null), null);

        var entry = journal.Entries.Last(item => item.Kind == JournalKind.New);
        TestAssert.AreEqual(
            "TCP  PID=42  -> 198.18.5.119:443  (local 127.0.0.1:50374)  attempting",
            entry.Text,
            "an unknown name adds no brackets");
    }

    [Fact]
    public void UdpLineHasNoPeerAndNoState()
    {
        var journal = CreateJournal();
        journal.BeginSession("game.exe", TimeSpan.FromSeconds(1), true, true);

        journal.ApplySnapshot(Track(42), Snapshot(null, Udp(42, "0.0.0.0", 5353)), null);

        var entry = journal.Entries.Last(item => item.Kind == JournalKind.Udp);
        TestAssert.AreEqual("UDP  PID=42  0.0.0.0:5353  (local endpoint, peer not reported)", entry.Text, "the UDP line has no peer and no state");
    }

    [Fact]
    public void TargetLineHasItsOwnText()
    {
        var journal = CreateJournal();
        journal.BeginSession("game.exe", TimeSpan.FromSeconds(1), true, true);

        var entry = journal.AddTarget(new DnsQueryRecord(42, "example.com", At), Track(42));

        TestAssert.IsNotNull(entry, "the query is reported");
        TestAssert.AreEqual("TARGET  PID=42  example.com  (DNS query made by this process)", entry!.Text, "the target line text");
        TestAssert.AreEqual(JournalKind.Target, entry.Kind, "the target line has its own kind");
    }

    [Fact]
    public void ChildPidIsMarkedInEveryLine()
    {
        var journal = CreateJournal();
        journal.BeginSession("launcher.exe", TimeSpan.FromSeconds(1), true, true);

        journal.ApplySnapshot(Track(42, 77), Snapshot(Tcp(77, "127.0.0.1", 5000, "198.18.5.119", 443, TcpConnectionState.Established), null), null);

        var entry = journal.Entries.Last(item => item.Kind == JournalKind.Child);
        TestAssert.IsTrue(entry.Text.StartsWith("TCP  PID=77 [child]  ->", StringComparison.Ordinal), "the child marker is in the line");
    }

    [Fact]
    public void StateChangeAddsThePreviousStateAndRepeatsNothing()
    {
        var journal = CreateJournal();
        journal.BeginSession("game.exe", TimeSpan.FromSeconds(1), true, true);
        var track = Track(42);

        journal.ApplySnapshot(track, Snapshot(Tcp(42, "127.0.0.1", 5000, "198.18.5.119", 443, TcpConnectionState.SynSent), null), null);
        journal.ApplySnapshot(track, Snapshot(Tcp(42, "127.0.0.1", 5000, "198.18.5.119", 443, TcpConnectionState.SynSent), null), null);
        journal.ApplySnapshot(track, Snapshot(Tcp(42, "127.0.0.1", 5000, "198.18.5.119", 443, TcpConnectionState.Established), null), null);

        var tcpLines = journal.Entries.Where(item => item.Kind is JournalKind.New or JournalKind.Tcp).ToList();
        TestAssert.AreEqual(2, tcpLines.Count, "an unchanged state adds no line");
        TestAssert.AreEqual(
            "TCP  PID=42  -> 198.18.5.119:443  (local 127.0.0.1:5000)  connected  (was attempting)",
            tcpLines[1].Text,
            "the changed state names the previous one");
    }

    [Fact]
    public void ConnectEventLineExistsOnlyForAConfirmedFailure()
    {
        var journal = CreateJournal();
        journal.BeginSession("game.exe", TimeSpan.FromSeconds(1), true, true);
        var track = Track(42);

        var refused = journal.AddConnectEvent(Connect(ConnectOutcome.Refused, 0xC0000236), track, null);
        TestAssert.IsNotNull(refused, "a refusal is a line");
        TestAssert.AreEqual(
            "TCP  PID=42  -> 198.18.5.119:443  refused  (connect event, no local socket seen)",
            refused!.Text,
            "the connect event text");
        TestAssert.AreEqual(JournalKind.Warn, refused.Kind, "a failure is a warning line");

        TestAssert.IsNull(journal.AddConnectEvent(Connect(ConnectOutcome.Connected, 0), track, null), "success is visible as a socket");
        TestAssert.IsNull(journal.AddConnectEvent(Connect(ConnectOutcome.None, 0x00000103), track, null), "a pending status is no line");
        TestAssert.IsNull(journal.AddConnectEvent(Connect(ConnectOutcome.Refused, 0xC0000236) with { Address = null }, track, null), "a line without an address is not printed");
    }

    [Fact]
    public void RepeatedRefusalIsSuppressedForFiveSeconds()
    {
        var clock = 100.0;
        var journal = CreateJournal(monotonic: () => clock);
        journal.BeginSession("game.exe", TimeSpan.FromSeconds(1), true, true);
        var track = Track(42);

        TestAssert.IsNotNull(journal.AddConnectEvent(Connect(ConnectOutcome.Refused, 0xC0000236), track, null), "the first refusal is a line");
        clock += 4.9;
        TestAssert.IsNull(journal.AddConnectEvent(Connect(ConnectOutcome.Refused, 0xC0000236), track, null), "a repeat within 5 s is suppressed");
        clock += 0.2;
        TestAssert.IsNotNull(journal.AddConnectEvent(Connect(ConnectOutcome.Refused, 0xC0000236), track, null), "after 5 s the refusal is shown again");
    }

    [Fact]
    public void RepeatedTargetIsSuppressedForSixtySeconds()
    {
        var clock = 10.0;
        var journal = CreateJournal(monotonic: () => clock);
        journal.BeginSession("game.exe", TimeSpan.FromSeconds(1), true, true);
        var track = Track(42);

        TestAssert.IsNotNull(journal.AddTarget(new DnsQueryRecord(42, "example.com", At), track), "the first target is a line");
        clock += 59;
        TestAssert.IsNull(journal.AddTarget(new DnsQueryRecord(42, "example.com", At.AddSeconds(59)), track), "a repeat within 60 s is suppressed");
        clock += 2;
        TestAssert.IsNotNull(journal.AddTarget(new DnsQueryRecord(42, "example.com", At.AddSeconds(61)), track), "after 60 s the name is shown again");
    }

    [Fact]
    public void DedupeMapsStayBounded()
    {
        var clock = 0.0;
        var journal = CreateJournal(monotonic: () => clock, options: new JournalOptions { MaxDedupeKeys = 3 });
        journal.BeginSession("game.exe", TimeSpan.FromSeconds(1), true, true);
        var track = Track(42);

        for (var index = 0; index < 20; index++)
        {
            clock += 10;
            journal.AddTarget(new DnsQueryRecord(42, "host" + index.ToString(System.Globalization.CultureInfo.InvariantCulture) + ".example.com", At), track);
        }

        TestAssert.IsTrue(journal.TargetDedupeKeys <= 3, "the target map stays within its limit");
        TestAssert.AreEqual(20, journal.Entries.Count(item => item.Kind == JournalKind.Target), "every distinct name still gets a line");
    }

    [Fact]
    public void LimitOfSocketLinesIsReportedOnce()
    {
        var journal = CreateJournal(options: new JournalOptions { MaxSockets = 1 });
        journal.BeginSession("game.exe", TimeSpan.FromSeconds(1), true, true);
        var track = Track(42);

        journal.ApplySnapshot(track, Snapshot(Tcp(42, "127.0.0.1", 5000, "198.18.5.119", 443, TcpConnectionState.Established), null), null);
        journal.ApplySnapshot(track, Snapshot(
            Tcp(42, "127.0.0.1", 5001, "198.18.5.119", 443, TcpConnectionState.Established),
            null), null);
        journal.ApplySnapshot(track, Snapshot(
            Tcp(42, "127.0.0.1", 5002, "198.18.5.120", 443, TcpConnectionState.Established),
            null), null);

        var limitLines = journal.Entries.Where(item => item.Text.Contains("Socket limit reached", StringComparison.Ordinal)).ToList();
        TestAssert.AreEqual(1, limitLines.Count, "the limit is reported once");
        TestAssert.IsTrue(journal.Truncated, "the journal remembers that it dropped a socket");
    }

    [Fact]
    public void EntryLimitKeepsTheNewestLines()
    {
        var journal = CreateJournal(options: new JournalOptions { MaxEntries = 3 });
        journal.BeginSession("game.exe", TimeSpan.FromSeconds(1), true, true);
        for (var index = 0; index < 5; index++)
        {
            journal.AddInfo("line " + index.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }

        TestAssert.AreEqual(3, journal.Entries.Count, "the kept lines are bounded");
        TestAssert.AreEqual(7, journal.TotalLines, "the total count still grows (two banner lines and five more)");
        TestAssert.IsTrue(journal.Entries.Last().Text.EndsWith("line 4", StringComparison.Ordinal), "the newest line is kept");
    }

    [Fact]
    public void SourceErrorIsALineOfItsOwn()
    {
        var journal = CreateJournal();
        journal.BeginSession("game.exe", TimeSpan.FromSeconds(1), true, true);

        var result = journal.ApplySnapshot(Track(42), Snapshot(null, null, "TCP: table read failed with code 5"), null);

        TestAssert.AreEqual(1, result.Added.Count, "one error line");
        TestAssert.AreEqual(JournalKind.Error, result.Added[0].Kind, "the error is not an outcome");
        TestAssert.IsTrue(result.Added[0].Text.StartsWith("ERROR: socket snapshot:", StringComparison.Ordinal), "the error line names the source");
        TestAssert.AreEqual(0, result.Active, "a failed snapshot has no active sockets");
    }

    [Fact]
    public void ActiveCountsOnlyReportableSocketsOfTrackedProcesses()
    {
        var journal = CreateJournal();
        journal.BeginSession("game.exe", TimeSpan.FromSeconds(1), true, true);

        var result = journal.ApplySnapshot(
            Track(42),
            Snapshot(
                Tcp(42, "127.0.0.1", 5000, "198.18.5.119", 443, TcpConnectionState.Established),
                Tcp(42, "127.0.0.1", 5001, "198.18.5.120", 443, TcpConnectionState.SynSent),
                Tcp(42, "0.0.0.0", 8080, "0.0.0.0", 0, TcpConnectionState.Listen),
                Tcp(99, "127.0.0.1", 5002, "198.18.5.121", 443, TcpConnectionState.Established)),
            null);

        TestAssert.AreEqual(2, result.Active, "listen and foreign rows are not active attempts");
    }

    [Fact]
    public void UdpEndpointIsReportedAgainAfterItDisappears()
    {
        var journal = CreateJournal();
        journal.BeginSession("game.exe", TimeSpan.FromSeconds(1), true, true);
        var track = Track(42);

        journal.ApplySnapshot(track, Snapshot(null, Udp(42, "0.0.0.0", 5353)), null);
        journal.ApplySnapshot(track, Snapshot(null, null), null);
        journal.ApplySnapshot(track, Snapshot(null, Udp(42, "0.0.0.0", 5353)), null);

        TestAssert.AreEqual(2, journal.Entries.Count(item => item.Kind == JournalKind.Udp), "a returning endpoint is a new line");
    }

    [Fact]
    public void StaleEventsAreNotPrinted()
    {
        var journal = CreateJournal();
        journal.BeginSession("game.exe", TimeSpan.FromSeconds(1), true, true);

        var stale = Connect(ConnectOutcome.Refused, 0xC0000236) with { Timestamp = Started.AddSeconds(-1) };
        TestAssert.IsNull(journal.AddConnectEvent(stale, Track(42), null), "an event from before the session is not printed");
        TestAssert.IsNull(journal.AddTarget(new DnsQueryRecord(42, "example.com", Started.AddSeconds(-1)), Track(42)), "a stale query is not printed");
    }

    [Fact]
    public void ExportRepeatsTheLinesInTheirOriginalOrder()
    {
        var journal = CreateJournal();
        journal.BeginSession("game.exe", TimeSpan.FromSeconds(1), true, true);
        journal.ApplySnapshot(Track(42), Snapshot(Tcp(42, "127.0.0.1", 5000, "198.18.5.119", 443, TcpConnectionState.SynSent), null), null);
        journal.ApplySnapshot(Track(42), Snapshot(Tcp(42, "127.0.0.1", 5000, "198.18.5.119", 443, TcpConnectionState.Established), null), null);
        journal.AddTarget(new DnsQueryRecord(42, "example.com", At), Track(42));
        journal.AddError("process scan", "access denied");

        var export = journal.BuildExport(new ExportContext("game.exe", new[] { 42 }, "start", "now", journal.Statistics(1, 1, 1)));
        var lines = export.Split('\n');
        var journalIndex = Array.FindIndex(lines, line => line.StartsWith("Journal (", StringComparison.Ordinal));
        var body = lines.Skip(journalIndex + 1).Where(line => line.Length > 0).ToList();

        TestAssert.AreEqual(journal.Entries.Count, body.Count, "the export has exactly the journal lines");
        for (var index = 0; index < body.Count; index++)
        {
            TestAssert.AreEqual(journal.Entries[index].ToDisplayLine(), body[index], "line " + index.ToString(System.Globalization.CultureInfo.InvariantCulture) + " keeps its order and stamp");
        }
    }

    [Fact]
    public void ExportIsUtf8WithoutBomAndReadsBackUnchanged()
    {
        var journal = CreateJournal();
        journal.BeginSession("игра.exe", TimeSpan.FromSeconds(1), true, true);
        journal.AddInfo("строка с кириллицей");
        var context = new ExportContext("игра.exe", new[] { 42 }, "start", "now", journal.Statistics(0, 1, 1));
        var expected = journal.BuildExport(context);
        var path = Path.Combine(Path.GetTempPath(), "connectmonitor-export-" + Guid.NewGuid().ToString("N") + ".log");

        try
        {
            JournalExport.Write(journal, context, path);
            var bytes = File.ReadAllBytes(path);

            TestAssert.IsFalse(
                bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF,
                "the export has no byte order mark");
            TestAssert.AreEqual(expected, JournalExport.Utf8.GetString(bytes), "the file contains exactly the exported text");
            TestAssert.IsTrue(File.ReadAllText(path, JournalExport.Utf8).Contains("строка с кириллицей", StringComparison.Ordinal), "non-ASCII text survives the write");
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void EntriesAreACopySoABackgroundWriterCannotBreakAReader()
    {
        var journal = CreateJournal();
        journal.BeginSession("game.exe", TimeSpan.FromSeconds(1), true, true);

        var read = journal.Entries;
        journal.AddInfo("a line added after the read");

        TestAssert.AreEqual(2, read.Count, "the copy taken before the write does not change");
        TestAssert.AreEqual(3, journal.Entries.Count, "a new read sees the new line");
    }

    [Fact]
    public void ABackgroundWriterDoesNotBreakReaders()
    {
        var journal = CreateJournal();
        journal.BeginSession("game.exe", TimeSpan.FromSeconds(1), true, true);
        var track = Track(42);
        var done = 0;
        Exception? failure = null;

        var writer = Task.Run(() =>
        {
            try
            {
                for (var index = 0; index < 300; index++)
                {
                    var suffix = index.ToString(System.Globalization.CultureInfo.InvariantCulture);
                    journal.ApplySnapshot(
                        track,
                        Snapshot(Tcp(42, "127.0.0.1", 5000 + (index % 20), "198.18.5.119", 443, TcpConnectionState.Established), null),
                        null);
                    journal.AddInfo("background line " + suffix);
                    journal.AddTarget(new DnsQueryRecord(42, "host" + suffix + ".example.com", At), track);
                    journal.AddError("background source", "stage " + suffix);
                }
            }
            catch (Exception exception)
            {
                failure = exception;
            }
            finally
            {
                Volatile.Write(ref done, 1);
            }
        });

        var reader = Task.Run(() =>
        {
            try
            {
                while (Volatile.Read(ref done) == 0)
                {
                    var entries = journal.Entries;
                    TestAssert.IsTrue(entries.Count >= 0, "a read returns a list");
                    journal.BuildExport(new ExportContext("game.exe", new[] { 42 }, "start", "now", journal.Statistics(0, 1, 1)));
                    _ = journal.TotalLines;
                    _ = journal.Truncated;
                }
            }
            catch (Exception exception)
            {
                failure = exception;
            }
        });

        Task.WaitAll(writer, reader);

        TestAssert.IsNull(failure, "no reader and no writer throws: " + failure?.Message);
        TestAssert.IsTrue(journal.Entries.Count > 0, "the writer added lines");
        TestAssert.AreEqual(journal.Entries.Count, journal.Entries.Count, "the journal stays readable after the race");
    }

    [Fact]
    public void ClearResetsTheJournalButNotTheDiagnostics()
    {
        var journal = CreateJournal(options: new JournalOptions { MaxSockets = 1 });
        var diagnostics = new Diagnostics();
        journal.BeginSession("game.exe", TimeSpan.FromSeconds(1), true, true);
        var track = Track(42);
        journal.ApplySnapshot(track, Snapshot(
            Tcp(42, "127.0.0.1", 5000, "198.18.5.119", 443, TcpConnectionState.Established),
            Tcp(42, "127.0.0.1", 5001, "198.18.5.120", 443, TcpConnectionState.Established)), null);
        journal.AddTarget(new DnsQueryRecord(42, "example.com", At), track);
        diagnostics.QueueDropped();
        TestAssert.IsTrue(journal.Truncated, "the limit was reached before the clear");

        journal.Clear();

        TestAssert.AreEqual(0, journal.Entries.Count, "the window is empty after a clear");
        TestAssert.AreEqual(0, journal.TotalLines, "the line counter starts again");
        TestAssert.IsFalse(journal.Truncated, "the clear is a new start, not a hidden limit");
        TestAssert.AreEqual(0, journal.TargetDedupeKeys, "the repeat maps are empty");
        TestAssert.AreEqual(1L, diagnostics.Snapshot().QueueDrops, "the diagnostic counter is not part of the clear");

        journal.ApplySnapshot(track, Snapshot(
            Tcp(42, "127.0.0.1", 5000, "198.18.5.119", 443, TcpConnectionState.Established),
            Tcp(42, "127.0.0.1", 5001, "198.18.5.120", 443, TcpConnectionState.Established)), null);
        TestAssert.IsTrue(
            journal.Entries.Any(entry => entry.Text.Contains("Socket limit reached", StringComparison.Ordinal)),
            "a limit reached after the clear is said again instead of staying silent");
    }

    [Fact]
    public void ExportHeaderNamesTheGivenVersion()
    {
        var journal = new Journal(new JournalOptions { Version = "5.2.1" }, clock: () => At);
        journal.BeginSession("game.exe", TimeSpan.FromSeconds(1), true, true);

        var text = journal.BuildExport(new ExportContext(
            "game.exe",
            Array.Empty<int>(),
            "2026-11-30 15:00:00",
            "2026-11-30 15:00:10",
            journal.Statistics(active: 0, targetPids: 0, trackedPids: 0)));
        var lines = text.Split('\n');

        TestAssert.AreEqual("Connection Monitor v5.2.1 - session export", lines[0], "the header names the version it was given");
    }
    [Fact]
    public void ExportRepeatsTheWindowLines()
    {
        var journal = CreateJournal();
        journal.BeginSession("game.exe", TimeSpan.FromSeconds(1), true, true);
        journal.ApplySnapshot(Track(42), Snapshot(Tcp(42, "127.0.0.1", 50374, "198.18.5.119", 443, TcpConnectionState.Established), null), null);
        journal.AddError("process scan", "access denied");

        var text = journal.BuildExport(new ExportContext(
            "game.exe",
            new[] { 42 },
            "2026-11-30 15:00:00",
            "2026-11-30 15:00:10",
            journal.Statistics(active: 1, targetPids: 1, trackedPids: 1)));
        var lines = text.Split('\n');

        TestAssert.AreEqual("Connection Monitor - session export", lines[0], "the header names no version when none was given");
        TestAssert.AreEqual("Process filter: game.exe", lines[1], "the header names the filter");
        TestAssert.AreEqual("Target PIDs seen: 42", lines[2], "the header lists the target pids");
        TestAssert.AreEqual("Session started: 2026-11-30 15:00:00", lines[3], "the header names the start");
        TestAssert.AreEqual("Exported: 2026-11-30 15:00:10", lines[4], "the header names the export time");
        TestAssert.AreEqual("Sockets seen: 1 | Active at export: 1", lines[5], "the header counts the sockets");
        TestAssert.IsTrue(text.Contains("What this data can and cannot show:", StringComparison.Ordinal), "the export repeats the limits");
        TestAssert.IsTrue(text.Contains("Journal (" + journal.Entries.Count.ToString(System.Globalization.CultureInfo.InvariantCulture) + " lines):", StringComparison.Ordinal), "the export names the line count");
        foreach (var entry in journal.Entries)
        {
            TestAssert.IsTrue(text.Contains(entry.ToDisplayLine(), StringComparison.Ordinal), "every window line is in the export: " + entry.Text);
        }

        TestAssert.IsTrue(text.EndsWith("\n", StringComparison.Ordinal), "the export ends with a newline");
    }

    [Fact]
    public void ExportWithoutFilterOrTargetsUsesDashes()
    {
        var journal = CreateJournal();
        var text = journal.BuildExport(new ExportContext(string.Empty, Array.Empty<int>(), string.Empty, "now", new JournalStatistics(0, 0, 0, 0, 0, false)));
        var lines = text.Split('\n');

        TestAssert.AreEqual("Process filter: -", lines[1], "an empty filter is a dash");
        TestAssert.AreEqual("Target PIDs seen: -", lines[2], "no targets is a dash");
        TestAssert.AreEqual("Session started: -", lines[3], "an unknown start is a dash");
        TestAssert.AreEqual(7, lines.Count(line => line.StartsWith("  ", StringComparison.Ordinal)), "seven limits are listed");
    }

    [Fact]
    public void DiagnosticsSeparateSourceFailuresFromOutcomes()
    {
        var diagnostics = new Diagnostics();

        diagnostics.TcpSnapshotFailed("table read failed");
        diagnostics.TcpSnapshotFailed("table read failed again");
        diagnostics.UdpSnapshotSucceeded();
        diagnostics.ProcessScanSucceeded();

        var snapshot = diagnostics.Snapshot();
        TestAssert.AreEqual(2, snapshot.TcpFailures, "two TCP failures are counted");
        TestAssert.AreEqual(2, snapshot.TcpSnapshots, "both attempts are counted");
        TestAssert.AreEqual(1, snapshot.UdpSnapshots, "the UDP read is counted");
        TestAssert.AreEqual(1, snapshot.ProcessScans, "the process scan is counted");
        TestAssert.IsFalse(snapshot.HasLosses, "a source failure is not an event loss");
        TestAssert.AreEqual("table read failed again", snapshot.LastError, "the last error is kept");
    }

    [Fact]
    public void DiagnosticsKeepSystemLossesAndAppDropsApart()
    {
        var diagnostics = new Diagnostics();
        diagnostics.UpdateEventCounters(new TraceLostCounters(2, 1, 3));
        diagnostics.QueueDropped();

        var snapshot = diagnostics.Snapshot();

        TestAssert.IsNotNull(snapshot.EventCounters, "the trace counters are kept");
        TestAssert.AreEqual(2UL, snapshot.EventCounters!.SessionEventsLost, "system losses are kept");
        TestAssert.AreEqual(1UL, snapshot.EventCounters.SessionRealTimeBuffersLost, "real-time buffer losses are kept");
        TestAssert.AreEqual(3UL, snapshot.EventCounters.ConsumerEventsLost, "consumer losses are kept");
        TestAssert.AreEqual(1L, snapshot.QueueDrops, "the application drops are counted separately");
        TestAssert.IsTrue(snapshot.HasLosses, "any of the three losses is a loss");
    }

    private static Journal CreateJournal(Func<double>? monotonic = null, JournalOptions? options = null)
    {
        return new Journal(options ?? new JournalOptions(), clock: () => At, monotonic: monotonic);
    }

    private static ProcessTrack Track(params int[] targetPids)
    {
        var target = new HashSet<int>(targetPids);
        return new ProcessTrack(target, new HashSet<int>(targetPids));
    }

    private static ProcessTrack Track(int targetPid, int childPid)
    {
        return new ProcessTrack(new HashSet<int> { targetPid }, new HashSet<int> { targetPid, childPid });
    }

    private static TcpConnection Tcp(int pid, string localAddress, int localPort, string remoteAddress, int remotePort, TcpConnectionState state)
    {
        return new TcpConnection(
            pid,
            IPAddress.Parse(localAddress),
            localPort,
            IPAddress.Parse(remoteAddress),
            remotePort,
            state);
    }

    private static UdpEndpoint Udp(int pid, string address, int port)
    {
        return new UdpEndpoint(pid, IPAddress.Parse(address), port);
    }

    private static SocketSnapshot Snapshot(TcpConnection? tcp, UdpEndpoint? udp, string? error = null)
    {
        return new SocketSnapshot(
            tcp == null ? Array.Empty<TcpConnection>() : new[] { tcp },
            udp == null ? Array.Empty<UdpEndpoint>() : new[] { udp },
            error);
    }

    private static SocketSnapshot Snapshot(params TcpConnection[] tcp)
    {
        return new SocketSnapshot(tcp, Array.Empty<UdpEndpoint>(), null);
    }

    private static NameLookup? Names(string address, string name)
    {
        return (pid, remote) => remote == address ? name : null;
    }

    private static ConnectRecord Connect(ConnectOutcome outcome, uint? status)
    {
        return new ConnectRecord(42, "198.18.5.119", 443, status, outcome, 1018, 0xAA, At);
    }
}
