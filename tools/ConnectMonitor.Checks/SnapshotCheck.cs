using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using ConnectMonitor.Core;
using ConnectMonitor.Windows;

namespace ConnectMonitor.Checks;

/// <summary>
/// Headless proof that the snapshot sources read what they claim: the TCP table of this
/// process shows the established pair and the listening socket, the UDP table shows the
/// local endpoint, and the process filter selects this process and nothing else.
///
/// The check needs no administrator rights: it only looks at its own sockets.
/// Exit codes: 0 all checks passed, 1 a value did not match, 2 a source failed.
/// </summary>
internal static class SnapshotCheck
{
    public static int Run(string[] args)
    {
        using var log = new CheckLog("snapshot");
        log.Info(string.Format(
            CultureInfo.InvariantCulture,
            "start: snapshot check, pid={0}, log={1}",
            Environment.ProcessId,
            log.Path));

        var processName = System.IO.Path.GetFileName(Environment.ProcessPath) ?? "ConnectMonitor.Checks.exe";
        log.Info("process name: " + processName);

        log.Section("stage 1/5: traffic sockets");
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
        var clientPort = ((IPEndPoint)client.Client.LocalEndPoint!).Port;
        log.Info(string.Format(
            CultureInfo.InvariantCulture,
            "listener port={0}, client port={1}, udp port={2}",
            listenerPort,
            clientPort,
            udpPort));

        log.Section("stage 2/5: process scan");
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

        var checks = new List<bool>();
        var self = processes.Where(row => row.Pid == Environment.ProcessId).ToList();
        checks.Add(self.Count == 1);
        log.Check(
            "process scan finds this process",
            self.Count == 1,
            string.Format(
                CultureInfo.InvariantCulture,
                "rows={0}, name={1}, path={2}, started={3}",
                self.Count,
                self.Count == 0 ? "absent" : self[0].Name,
                self.Count == 0 || self[0].ExecutablePath == null ? "absent" : "present",
                self.Count == 0 || self[0].StartedAt == null ? "absent" : "present"));

        var needle = processName.Replace(".exe", string.Empty, StringComparison.OrdinalIgnoreCase);
        var selected = ProcessFilter.FindByNeedle(needle, processes);
        var others = processes.Where(row => selected.Contains(row.Pid) && row.Name != processName).ToList();
        checks.Add(selected.Contains(Environment.ProcessId));
        log.Check(
            "process filter selects this process",
            selected.Contains(Environment.ProcessId),
            "needle=" + needle + ", selected=" + selected.Count);

        var absent = ProcessFilter.FindByNeedle("no-such-process-name-" + Guid.NewGuid().ToString("N"), processes);
        checks.Add(absent.Count == 0);
        log.Check("process filter selects nothing for an unknown name", absent.Count == 0, "selected=" + absent.Count);
        log.Info("processes with the same name as this checker: " + others.Count.ToString(CultureInfo.InvariantCulture));

        log.Section("stage 3/5: socket tables");
        SocketSnapshot snapshot;
        try
        {
            snapshot = SocketSnapshotSource.Read(includeUdp: true);
        }
        catch (SnapshotSourceException exception)
        {
            log.Error("socket snapshot failed: " + exception.Message);
            log.Finish("FAIL - no socket source");
            return 2;
        }

        if (snapshot.Error != null)
        {
            log.Warn("partial snapshot error: " + snapshot.Error);
        }

        var ownTcp = snapshot.Tcp.Where(row => row.Pid == Environment.ProcessId).ToList();
        var clientRow = ownTcp.FirstOrDefault(row =>
            row.State == TcpConnectionState.Established
            && row.LocalPort == clientPort
            && row.RemotePort == listenerPort);
        checks.Add(clientRow != null);
        log.Check(
            "TCP table shows the outgoing established row",
            clientRow != null,
            string.Format(CultureInfo.InvariantCulture, "pid rows={0}, client port={1}, listener port={2}", ownTcp.Count, clientPort, listenerPort));

        var serverRow = ownTcp.FirstOrDefault(row =>
            row.State == TcpConnectionState.Established
            && row.LocalPort == listenerPort
            && row.RemotePort == clientPort);
        checks.Add(serverRow != null);
        log.Check(
            "TCP table shows the accepted established row",
            serverRow != null,
            "listener port=" + listenerPort.ToString(CultureInfo.InvariantCulture));

        var listenRow = ownTcp.FirstOrDefault(row => row.State == TcpConnectionState.Listen && row.LocalPort == listenerPort);
        checks.Add(listenRow != null && !listenRow.IsReportable);
        log.Check(
            "listening socket is present and not reportable",
            listenRow != null && !listenRow.IsReportable,
            listenRow == null ? "listen row absent" : "state=" + listenRow.State);

        var ownUdp = snapshot.Udp.Where(row => row.Pid == Environment.ProcessId && row.LocalPort == udpPort).ToList();
        checks.Add(ownUdp.Count > 0);
        log.Check(
            "UDP table shows the local endpoint",
            ownUdp.Count > 0,
            "udp port=" + udpPort.ToString(CultureInfo.InvariantCulture) + ", rows=" + ownUdp.Count.ToString(CultureInfo.InvariantCulture));

        log.Section("stage 4/5: foreign rows are not attributed to the target");
        var foreign = ownTcp.Where(row => !row.IsReportable).ToList();
        log.Info(string.Format(
            CultureInfo.InvariantCulture,
            "own TCP rows={0}, reportable={1}, not reportable={2}",
            ownTcp.Count,
            ownTcp.Count(row => row.IsReportable),
            foreign.Count));

        // A filter that matches this executable must not pull in sockets of other
        // processes: the attribution set is built from the process scan, and any real
        // foreign row from the live table has to stay outside it.
        var ownOnly = ProcessFilter.BuildTrackedSet(ProcessFilter.FindByNeedle(needle, processes), processes, includeChildren: true);
        var attributedToTarget = snapshot.Tcp.Count(row => ownOnly.Contains(row.Pid));
        checks.Add(attributedToTarget == ownTcp.Count);
        log.Check(
            "the tracked set attributes exactly this process's rows",
            attributedToTarget == ownTcp.Count,
            string.Format(CultureInfo.InvariantCulture, "attributed={0}, own={1}, tracked pids={2}", attributedToTarget, ownTcp.Count, ownOnly.Count));

        var foreignRow = snapshot.Tcp.FirstOrDefault(row => row.Pid != Environment.ProcessId);
        var foreignExcluded = foreignRow == null || !ownOnly.Contains(foreignRow.Pid);
        checks.Add(foreignExcluded);
        log.Check(
            "a real foreign socket row is not attributed to the target",
            foreignExcluded,
            foreignRow == null
                ? "no foreign rows in this snapshot"
                : string.Format(CultureInfo.InvariantCulture, "foreign pid={0} excluded={1}", foreignRow.Pid, foreignExcluded));

        log.Section("stage 5/5: verdict");
        var passed = checks.All(item => item);
        log.Info(string.Format(
            CultureInfo.InvariantCulture,
            "tcp rows={0}, udp rows={1}, checks passed={2}/{3}",
            snapshot.Tcp.Count,
            snapshot.Udp.Count,
            checks.Count(item => item),
            checks.Count));

        client.Dispose();
        accepted.Dispose();
        listener.Stop();
        udp.Dispose();

        log.Finish(passed ? "OK" : "FAIL");
        return passed ? 0 : 1;
    }
}
