using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using ConnectMonitor.Core;
using ConnectMonitor.Windows;

namespace ConnectMonitor.Checks;

/// <summary>
/// Headless proof of the session layer: one start, a refused second start, a stop inside the
/// timeout, live snapshot lines, the export and the diagnostics text.
///
/// Exit codes: 0 all checks passed, 1 a value did not match, 2 a source failed.
/// </summary>
internal static class JournalCheck
{
    private static readonly TimeSpan StopTimeout = TimeSpan.FromSeconds(5);

    public static int Run(string[] args)
    {
        using var log = new CheckLog("journal");
        log.Info(string.Format(
            CultureInfo.InvariantCulture,
            "start: journal check, pid={0}, log={1}",
            Environment.ProcessId,
            log.Path));

        log.Section("stage 1/5: traffic");
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var listenerPort = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var udpPort = ((IPEndPoint)udp.Client.LocalEndPoint!).Port;
        using var client = new TcpClient();
        try
        {
            client.Connect(IPAddress.Loopback, listenerPort);
        }
        catch (SocketException exception)
        {
            log.Error("loopback connect failed: " + exception.Message);
            listener.Stop();
            log.Finish("FAIL - traffic could not be created");
            return 2;
        }

        using var accepted = listener.AcceptTcpClient();
        log.Info(string.Format(
            CultureInfo.InvariantCulture,
            "listener port={0}, udp port={1}",
            listenerPort,
            udpPort));

        log.Section("stage 2/5: process selection");
        IReadOnlyList<ProcessRow> processes;
        try
        {
            processes = ProcessSnapshotSource.Read();
        }
        catch (SnapshotSourceException exception)
        {
            log.Error("process scan failed: " + exception.Message);
            log.Finish("FAIL - no process source");
            return 2;
        }

        var name = Path.GetFileName(Environment.ProcessPath) ?? "ConnectMonitor.Checks.exe";
        var needle = name.Replace(".exe", string.Empty, StringComparison.OrdinalIgnoreCase);
        var found = ProcessFilter.FindByNeedle(needle, processes);
        var identity = processes.FirstOrDefault(row => row.Pid == Environment.ProcessId && row.StartedAt.HasValue);

        log.Info(string.Format(
            CultureInfo.InvariantCulture,
            "target pids={0}, own process identity={1}",
            string.Join(",", found.OrderBy(pid => pid)),
            identity == null ? "not readable" : "readable"));
        if (!found.Contains(Environment.ProcessId) || identity == null)
        {
            log.Error("this process is not selected by its own name or its start time is not readable");
            listener.Stop();
            log.Finish("FAIL - no process identity");
            return 2;
        }

        log.Section("stage 3/5: session start, second start, stop");
        var journal = new Journal(new JournalOptions { Version = "5.2" });
        var diagnostics = new Diagnostics();
        var session = new MonitorSession(journal, diagnostics, new ProcessSnapshotSource(), new SocketSnapshotSource());
        var request = new SessionRequest(
            needle,
            TimeSpan.FromMilliseconds(500),
            IncludeChildren: true,
            IncludeUdp: true);
        var targetPids = found;

        var first = session.Start(request);
        log.Check("session started once", first.Started, first.Status.ToString());
        var second = session.Start(request);
        log.Check(
            "a second start is refused while the first runs",
            !second.Started && second.Status == SessionStartStatus.AlreadyRunning,
            second.Status.ToString());

        var watch = Stopwatch.StartNew();
        while (watch.Elapsed < TimeSpan.FromSeconds(2) && session.Cycles < 2)
        {
            System.Threading.Thread.Sleep(50);
        }

        watch.Restart();
        var stop = session.StopAsync(StopTimeout).GetAwaiter().GetResult();
        var stopSeconds = watch.Elapsed.TotalSeconds;
        log.Check(
            "stop finished inside the timeout",
            stop.Stopped && stop.Error == null,
            string.Format(CultureInfo.InvariantCulture, "{0:0.00}s of {1}s", stopSeconds, StopTimeout.TotalSeconds));
        log.Check("the session is no longer running", !session.IsRunning, "IsRunning=" + session.IsRunning.ToString(CultureInfo.InvariantCulture));
        log.Check(
            "two poll cycles ran",
            session.Cycles >= 2,
            "cycles=" + session.Cycles.ToString(CultureInfo.InvariantCulture) + ", active=" + session.LastActive.ToString(CultureInfo.InvariantCulture));

        foreach (var entry in journal.Entries)
        {
            log.Info("  line: " + entry.Text);
        }

        log.Section("stage 4/5: export and diagnostics");
        var statistics = journal.Statistics(session.LastActive, session.SeenTargetPids.Count, session.TrackedPids.Count);
        var exportContext = new ExportContext(
            needle,
            session.SeenTargetPids,
            "check",
            DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture),
            statistics);
        var export = journal.BuildExport(exportContext);

        // The export goes next to the log only when a writable directory exists: the check must
        // not fail and must never fall back to the current directory, which may be the repository.
        var exportDirectory = CheckPaths.Directory;
        var exportPath = exportDirectory == null
            ? null
            : Path.Combine(exportDirectory, "export-" + DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture) + ".log");
        var exportBytes = Array.Empty<byte>();
        if (exportPath == null)
        {
            log.Warn("no writable directory: the export file is not written, its text is checked in memory");
        }
        else
        {
            try
            {
                JournalExport.Write(journal, exportContext, exportPath);
                exportBytes = File.ReadAllBytes(exportPath);
                log.Info("export written: " + exportPath);
            }
            catch (Exception exception) when (exception is UnauthorizedAccessException or IOException)
            {
                log.Warn("the export file is not written: " + exception.Message);
                exportPath = null;
            }
        }

        var diagnosticsLines = session.Diagnostics.ToLines();
        foreach (var line in diagnosticsLines)
        {
            log.Info("  diagnostics: " + line);
        }

        log.Section("stage 5/5: verdict");
        var checks = new List<bool>();
        var ownLines = journal.Entries.Where(entry => entry.Pid == Environment.ProcessId).ToList();

        var establishedLine = ownLines.FirstOrDefault(entry =>
            entry.State == "connected" && entry.Port == listenerPort && entry.Text.Contains("(local ", StringComparison.Ordinal));
        checks.Add(establishedLine != null);
        log.Check(
            "journal has the connected TCP line with a local socket",
            establishedLine != null,
            establishedLine == null ? "absent" : establishedLine.Text);

        var udpLine = ownLines.FirstOrDefault(entry =>
            entry.Text.StartsWith("UDP  ", StringComparison.Ordinal) && entry.Port == udpPort);
        checks.Add(udpLine != null);
        log.Check(
            "journal has the UDP line without peer or state",
            udpLine != null,
            udpLine == null ? "absent" : udpLine.Text);

        var noPeerInUdp = journal.Entries
            .Where(entry => entry.Text.StartsWith("UDP  ", StringComparison.Ordinal))
            .All(entry => entry.Text.Contains("(local endpoint, peer not reported)", StringComparison.Ordinal));
        checks.Add(noPeerInUdp);
        log.Check("every UDP line says the peer is not reported", noPeerInUdp, "checked all UDP lines");

        var exportHasHeader = export.Contains("What this data can and cannot show:", StringComparison.Ordinal)
            && export.Contains("Target PIDs seen:", StringComparison.Ordinal)
            && export.Contains("Journal (" + journal.Entries.Count.ToString(CultureInfo.InvariantCulture) + " lines):", StringComparison.Ordinal);
        checks.Add(exportHasHeader);
        log.Check("export repeats the header and the line count", exportHasHeader, "lines=" + journal.Entries.Count.ToString(CultureInfo.InvariantCulture));

        var exportRepeatsLines = journal.Entries.All(entry => export.Contains(entry.ToDisplayLine(), StringComparison.Ordinal));
        checks.Add(exportRepeatsLines);
        log.Check("every journal line is in the export", exportRepeatsLines, "entries=" + journal.Entries.Count.ToString(CultureInfo.InvariantCulture));

        if (exportPath == null)
        {
            log.Warn("the UTF-8 check on disk is skipped: there is no export file");
        }
        else
        {
            var exportIsUtf8 = exportBytes.Length >= 3
                && !(exportBytes[0] == 0xEF && exportBytes[1] == 0xBB && exportBytes[2] == 0xBF)
                && string.Equals(JournalExport.Utf8.GetString(exportBytes), export, StringComparison.Ordinal);
            checks.Add(exportIsUtf8);
            log.Check(
                "the export file is the same text in UTF-8 without a BOM",
                exportIsUtf8,
                exportBytes.Length.ToString(CultureInfo.InvariantCulture) + " bytes");
        }

        var notMeasured = diagnosticsLines.Any(line => line == "Trace loss: not measured (the event source is not attached)");
        checks.Add(notMeasured);
        log.Check("diagnostics say the trace loss is not measured, not zero", notMeasured, "no event source in this check");

        var queueLine = diagnosticsLines.Any(line => line.StartsWith("Journal queue drops: ", StringComparison.Ordinal) && !line.Contains("not a", StringComparison.Ordinal));
        checks.Add(queueLine);
        log.Check("diagnostics show the journal queue drops", queueLine, "drops line present");

        session.Dispose();
        client.Dispose();
        accepted.Dispose();
        listener.Stop();
        udp.Dispose();

        var passed = checks.All(item => item);
        log.Info("export sha256=" + (exportPath == null
            ? "unavailable (no file)"
            : Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(exportPath)))));
        log.Finish(passed ? "OK" : "FAIL");
        return passed ? 0 : 1;
    }
}
