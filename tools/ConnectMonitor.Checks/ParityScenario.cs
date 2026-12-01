using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using ConnectMonitor.Core;
using ConnectMonitor.Windows;

namespace ConnectMonitor.Checks;

/// <summary>
/// Compares the Python and the C# implementations on the same live fixture: one checker
/// process, one descendant of the checker and one socket pair, a listener that must stay
/// out of the journal, a UDP endpoint, and one refused attempt made by the child.
///
/// Both sides read the real Windows tables and normalise them to the same text; the
/// comparison is on those texts, not on a summary. The status mapping is compared on a
/// fixed list of codes. A refusal that the snapshot did not catch is reported as not
/// observed instead of being replaced by a successful case.
///
/// Exit codes: 0 parity confirmed, 1 a value differs, 2 the fixture or the Python side failed.
/// </summary>
internal static class ParityScenario
{
    private static readonly TimeSpan ChildStartTimeout = TimeSpan.FromSeconds(20);
    private static readonly TimeSpan PythonTimeout = TimeSpan.FromSeconds(45);
    // The child outlives the Python call below even in a slow run: a missing fixture would
    // look like a difference between the two implementations.
    private const int ChildHoldMilliseconds = 150000;

    // Status codes the comparison covers: success, refusal, timeout, three unreachable
    // codes, reset, a pending status and one value that no implementation knows.
    private static readonly uint[] SampleStatuses =
    {
        ConnectOutcomeMap.StatusSuccess,
        ConnectOutcomeMap.StatusConnectionRefused,
        ConnectOutcomeMap.StatusIoTimeout,
        ConnectOutcomeMap.StatusNetworkUnreachable,
        ConnectOutcomeMap.StatusHostUnreachable,
        ConnectOutcomeMap.StatusRemoteNotListening,
        ConnectOutcomeMap.StatusConnectionReset,
        ConnectOutcomeMap.StatusPending,
        0xDEADBEEF,
    };

    public static int Run(string[] args)
    {
        using var log = new CheckLog("parity");
        log.Info(string.Format(
            CultureInfo.InvariantCulture,
            "start: parity check, pid={0}, log={1}",
            Environment.ProcessId,
            log.Path));

        var checks = new List<CheckResult>();

        log.Section("stage 1/7: the fixture of this process");
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var listenerPort = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var udpPort = ((IPEndPoint)udp.Client.LocalEndPoint!).Port;
        using var client = new TcpClient();
        Task<TcpClient>? accept = null;
        try
        {
            accept = listener.AcceptTcpClientAsync();
            client.Connect(IPAddress.Loopback, listenerPort);
        }
        catch (SocketException exception)
        {
            log.Error("loopback connect failed: " + exception.Message);
            listener.Stop();
            log.Finish("FAIL - the fixture could not be created");
            return 2;
        }

        using var accepted = accept!.Result;
        var clientPort = ((IPEndPoint)client.Client.LocalEndPoint!).Port;
        log.Info(string.Format(
            CultureInfo.InvariantCulture,
            "own fixture: listener port={0}, client port={1}, udp port={2}",
            listenerPort,
            clientPort,
            udpPort));

        log.Section("stage 2/7: the child process");
        var childJson = CheckFile("parity-child-" + Guid.NewGuid().ToString("N") + ".json");
        if (childJson == null)
        {
            log.Error("no writable directory for the child fixture file");
            listener.Stop();
            log.Finish("FAIL - no writable directory");
            return 2;
        }

        var childInfo = new ProcessStartInfo(Environment.ProcessPath ?? throw new InvalidOperationException("no process path"))
        {
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        childInfo.ArgumentList.Add("parity-child");
        childInfo.ArgumentList.Add(listenerPort.ToString(CultureInfo.InvariantCulture));
        childInfo.ArgumentList.Add(childJson);
        childInfo.ArgumentList.Add(ChildHoldMilliseconds.ToString(CultureInfo.InvariantCulture));

        Process? child = null;
        ParityChild.ParityChildFacts? childFacts = null;
        try
        {
            child = Process.Start(childInfo);
            if (child == null)
            {
                throw new InvalidOperationException("the child process did not start");
            }

            var deadline = DateTime.UtcNow + ChildStartTimeout;
            while (DateTime.UtcNow < deadline)
            {
                if (child.HasExited)
                {
                    throw new InvalidOperationException("the child exited with code " + child.ExitCode.ToString(CultureInfo.InvariantCulture));
                }

                if (File.Exists(childJson))
                {
                    childFacts = JsonSerializer.Deserialize<ParityChild.ParityChildFacts>(File.ReadAllText(childJson));
                    break;
                }

                Thread.Sleep(100);
            }
        }
        catch (Exception exception)
        {
            log.Error("the child process failed: " + exception.Message);
        }

        if (childFacts == null || childFacts.Pid <= 0)
        {
            log.Error("the child did not report its fixture within " + ChildStartTimeout.TotalSeconds.ToString(CultureInfo.InvariantCulture) + " s");
            listener.Stop();
            StopChild(child);
            log.Finish("FAIL - no child fixture");
            return 2;
        }

        // The child connected to the parent listener; accept it so the pair is established.
        using var childAccepted = TryAccept(listener);
        log.Info(string.Format(
            CultureInfo.InvariantCulture,
            "child: pid={0}, listen port={1}, udp port={2}, connect port={3}, refused port={4}, result={5}",
            childFacts.Pid,
            childFacts.ListenPort,
            childFacts.UdpPort,
            childFacts.ConnectLocalPort,
            childFacts.RefusedPort,
            childFacts.RefusedResult ?? "none"));

        var fixturePids = new[] { Environment.ProcessId, childFacts.Pid };
        var needle = System.IO.Path.GetFileNameWithoutExtension(Environment.ProcessPath ?? "ConnectMonitor.Checks");

        log.Section("stage 3/7: the C# tables");
        IReadOnlyList<ProcessRow> processes;
        SocketSnapshot snapshot;
        try
        {
            processes = ProcessSnapshotSource.Read();
            snapshot = SocketSnapshotSource.Read(includeUdp: true);
        }
        catch (SnapshotSourceException exception)
        {
            log.Error("the C# sources failed: " + exception.Message);
            listener.Stop();
            StopChild(child);
            log.Finish("FAIL - no C# source");
            return 2;
        }

        if (snapshot.Error != null)
        {
            log.Warn("partial snapshot error: " + snapshot.Error);
        }

        var csharpTcp = snapshot.Tcp
            .Where(row => fixturePids.Contains(row.Pid) && row.IsReportable)
            .Select(row => string.Format(
                CultureInfo.InvariantCulture,
                "{0}|{1}:{2}|{3}:{4}|{5}",
                row.Pid,
                row.LocalAddress,
                row.LocalPort,
                row.RemoteAddress,
                row.RemotePort,
                row.State == TcpConnectionState.Established ? "ESTABLISHED" : "SYN_SENT"))
            .OrderBy(text => text, StringComparer.Ordinal)
            .ToList();
        var csharpUdp = snapshot.Udp
            .Where(row => fixturePids.Contains(row.Pid))
            .Select(row => string.Format(CultureInfo.InvariantCulture, "{0}|{1}:{2}", row.Pid, row.LocalAddress, row.LocalPort))
            .OrderBy(text => text, StringComparer.Ordinal)
            .ToList();
        var csharpSelection = ProcessFilter.FindByNeedle(needle, processes).OrderBy(pid => pid).ToList();
        var csharpTracked = ProcessFilter.BuildTrackedSet(new HashSet<int>(csharpSelection), processes, includeChildren: true).OrderBy(pid => pid).ToList();
        var csharpNames = fixturePids.ToDictionary(
            pid => pid,
            pid =>
            {
                var row = processes.FirstOrDefault(item => item.Pid == pid);
                return row?.Name ?? string.Empty;
            });

        log.Info("C# tcp rows: " + (csharpTcp.Count == 0 ? "none" : string.Join(" ; ", csharpTcp)));
        log.Info("C# udp rows: " + (csharpUdp.Count == 0 ? "none" : string.Join(" ; ", csharpUdp)));

        log.Section("stage 4/7: the Python report");
        var pythonReport = CheckFile("parity-python-" + Guid.NewGuid().ToString("N") + ".json");
        if (pythonReport == null)
        {
            log.Error("no writable directory for the Python report");
            listener.Stop();
            StopChild(child);
            log.Finish("FAIL - no writable directory");
            return 2;
        }

        var pythonExit = RunPython(log, pythonReport, needle, fixturePids);
        if (pythonExit != 0)
        {
            listener.Stop();
            StopChild(child);
            log.Finish("FAIL - the Python side returned " + pythonExit.ToString(CultureInfo.InvariantCulture));
            return 2;
        }

        JsonDocument report;
        try
        {
            report = JsonDocument.Parse(File.ReadAllText(pythonReport));
        }
        catch (JsonException exception)
        {
            log.Error("the Python report is not usable: " + exception.Message);
            listener.Stop();
            StopChild(child);
            log.Finish("FAIL - no Python report");
            return 2;
        }

        using (report)
        {
            var root = report.RootElement;
            var pythonTcp = Strings(root, "tcp");
            var pythonUdp = Strings(root, "udp");
            var pythonNames = root.TryGetProperty("processes", out var namesElement)
                ? namesElement.EnumerateObject().ToDictionary(item => int.Parse(item.Name, CultureInfo.InvariantCulture), item => item.Value.GetString() ?? string.Empty)
                : new Dictionary<int, string>();
            var pythonSelection = root.TryGetProperty("selection", out var selectionElement)
                ? Ints(selectionElement, "selected")
                : new List<int>();
            var pythonTracked = root.TryGetProperty("selection", out var trackedElement)
                ? Ints(trackedElement, "tracked")
                : new List<int>();

            log.Section("stage 5/7: processes, selection and descendants");
            foreach (var pid in fixturePids)
            {
                var csharpName = csharpNames[pid];
                var pythonName = pythonNames.TryGetValue(pid, out var found) ? found : string.Empty;
                checks.Add(Compare(
                    "process name of pid " + pid.ToString(CultureInfo.InvariantCulture),
                    csharpName,
                    pythonName,
                    csharpName.Length > 0,
                    log));
            }

            checks.Add(Compare(
                "the name filter selects the same pids",
                string.Join(",", csharpSelection),
                string.Join(",", pythonSelection),
                csharpSelection.Count > 0,
                log));
            checks.Add(Compare(
                "the tracked set with descendants is the same",
                string.Join(",", csharpTracked),
                string.Join(",", pythonTracked),
                csharpTracked.Count > 0,
                log));
            checks.Add(new CheckResult(
                "the checker's own name selects the child with the same executable",
                csharpSelection.Contains(childFacts.Pid),
                "selected=" + string.Join(",", csharpSelection)));

            log.Section("stage 6/7: socket tables");
            checks.Add(Compare("TCP rows of the fixture", string.Join(" ; ", csharpTcp), string.Join(" ; ", pythonTcp), csharpTcp.Count > 0, log));
            checks.Add(Compare("UDP endpoints of the fixture", string.Join(" ; ", csharpUdp), string.Join(" ; ", pythonUdp), csharpUdp.Count > 0, log));

            var ownListenerRow = snapshot.Tcp.FirstOrDefault(row => row.Pid == Environment.ProcessId && row.LocalPort == listenerPort && row.State == TcpConnectionState.Listen);
            checks.Add(new CheckResult(
                "a listening socket is not a reportable row in C#",
                ownListenerRow != null && !ownListenerRow.IsReportable,
                ownListenerRow == null ? "listen row absent from the table" : "state=" + ownListenerRow.State));

            var synRows = snapshot.Tcp.Count(row => fixturePids.Contains(row.Pid) && row.State == TcpConnectionState.SynSent);
            log.Info(string.Format(
                CultureInfo.InvariantCulture,
                "live SYN_SENT rows of the fixture: {0}; the child's refused attempt result was {1}",
                synRows,
                childFacts.RefusedResult ?? "not reported"));
            log.Warn(synRows == 0
                ? "the live refusal was too short to appear in a snapshot; the status mapping is compared on the fixed sample below"
                : "a live SYN_SENT row was observed in this run");

            log.Section("stage 7/7: status mapping and verdict");
            var pythonEvents = root.TryGetProperty("events", out var eventsElement)
                ? eventsElement.EnumerateArray().ToList()
                : new List<JsonElement>();
            foreach (var status in SampleStatuses)
            {
                var csharpLabel = ConnectOutcomeMap.Label(ConnectOutcomeMap.Map(status)) ?? "none";
                var pythonLabel = "missing";
                foreach (var item in pythonEvents)
                {
                    if (item.TryGetProperty("status", out var statusElement)
                        && statusElement.TryGetUInt32(out var value)
                        && value == status
                        && item.TryGetProperty("record", out var record)
                        && record.ValueKind == JsonValueKind.Object
                        && record.TryGetProperty("result", out var resultElement))
                    {
                        pythonLabel = resultElement.GetString() ?? "none";
                    }
                }

                var known = status != ConnectOutcomeMap.StatusPending && status != 0xDEADBEEF;
                var expected = known ? csharpLabel == pythonLabel : csharpLabel == "none" && pythonLabel == "failed";
                checks.Add(new CheckResult(
                    "status 0x" + status.ToString("X8", CultureInfo.InvariantCulture) + " -> " + (known ? "same label" : "C# none, Python failed"),
                    expected,
                    "csharp=" + csharpLabel + ", python=" + pythonLabel));
            }

            log.Info("checks: " + checks.Count(item => item.Passed).ToString(CultureInfo.InvariantCulture) + "/" + checks.Count.ToString(CultureInfo.InvariantCulture));
            foreach (var item in checks)
            {
                log.Check(item.Label, item.Passed, item.Detail);
            }

            var passedAll = checks.All(item => item.Passed);
            listener.Stop();
            StopChild(child);
            log.Finish(passedAll ? "OK" : "FAIL");
            return passedAll ? 0 : 1;
        }
    }

    private static string? CheckFile(string name)
    {
        var directory = CheckPaths.Directory;
        return directory == null ? null : System.IO.Path.Combine(directory, name);
    }

    private static void StopChild(Process? child)
    {
        if (child == null)
        {
            return;
        }

        try
        {
            if (!child.HasExited)
            {
                child.Kill();
                child.WaitForExit(2000);
            }
        }
        catch (Exception exception) when (exception is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            // The fixture process already exited; nothing to stop.
        }
        finally
        {
            child.Dispose();
        }
    }

    private static TcpClient? TryAccept(TcpListener listener)
    {
        try
        {
            var accept = listener.AcceptTcpClientAsync();
            return accept.Wait(TimeSpan.FromSeconds(5)) ? accept.Result : null;
        }
        catch (Exception exception) when (exception is SocketException or AggregateException)
        {
            return null;
        }
    }

    private static int RunPython(CheckLog log, string reportPath, string needle, IReadOnlyList<int> pids)
    {
        var script = System.IO.Path.Combine(RepoRoot(), "scripts", "parity_snapshot.py");
        if (!File.Exists(script))
        {
            log.Error("the Python side is missing: " + script);
            return 2;
        }
        var start = new ProcessStartInfo("python")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        start.ArgumentList.Add(script);
        start.ArgumentList.Add("--out");
        start.ArgumentList.Add(reportPath);
        start.ArgumentList.Add("--needle");
        start.ArgumentList.Add(needle);
        foreach (var pid in pids)
        {
            start.ArgumentList.Add("--tcp-pid");
            start.ArgumentList.Add(pid.ToString(CultureInfo.InvariantCulture));
            start.ArgumentList.Add("--udp-pid");
            start.ArgumentList.Add(pid.ToString(CultureInfo.InvariantCulture));
            start.ArgumentList.Add("--process-pid");
            start.ArgumentList.Add(pid.ToString(CultureInfo.InvariantCulture));
        }

        log.Info("running " + string.Join(" ", start.ArgumentList) + " with timeout " + PythonTimeout.TotalSeconds.ToString(CultureInfo.InvariantCulture) + " s");
        try
        {
            using var process = Process.Start(start);
            if (process == null)
            {
                log.Error("python did not start");
                return 2;
            }

            if (!process.WaitForExit((int)PythonTimeout.TotalMilliseconds))
            {
                log.Error("python did not finish within " + PythonTimeout.TotalSeconds.ToString(CultureInfo.InvariantCulture) + " s");
                try
                {
                    process.Kill(entireProcessTree: true);
                }
                catch (InvalidOperationException)
                {
                    // The process exited between the timeout and the kill.
                }

                return 2;
            }

            log.Info("python exit code=" + process.ExitCode.ToString(CultureInfo.InvariantCulture));
            return process.ExitCode;
        }
        catch (Exception exception) when (exception is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            log.Error("python could not be started: " + exception.Message);
            return 2;
        }
    }

    private static string RepoRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory != null)
        {
            if (File.Exists(System.IO.Path.Combine(directory.FullName, "ConnectMonitor.slnx")))
            {
                return directory.FullName;
            }

            directory = directory.Parent;
        }

        return AppContext.BaseDirectory;
    }

    private static List<string> Strings(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out var element) || element.ValueKind != JsonValueKind.Array)
        {
            return new List<string>();
        }

        return element.EnumerateArray().Select(item => item.GetString() ?? string.Empty).OrderBy(text => text, StringComparer.Ordinal).ToList();
    }

    private static List<int> Ints(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out var element) || element.ValueKind != JsonValueKind.Array)
        {
            return new List<int>();
        }

        return element.EnumerateArray().Select(item => item.GetInt32()).OrderBy(value => value).ToList();
    }

    private static CheckResult Compare(string label, string csharpValue, string pythonValue, bool nonEmpty, CheckLog log)
    {
        var same = string.Equals(csharpValue, pythonValue, StringComparison.Ordinal);
        if (!same)
        {
            log.Warn(label + ": csharp=" + (csharpValue.Length == 0 ? "empty" : csharpValue));
            log.Warn(label + ": python=" + (pythonValue.Length == 0 ? "empty" : pythonValue));
        }

        return new CheckResult(label + " matches", same && nonEmpty, same
            ? (csharpValue.Length == 0 ? "both empty" : "identical")
            : "different");
    }

    private readonly record struct CheckResult(string Label, bool Passed, string Detail);
}
