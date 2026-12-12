using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using ConnectMonitor.Core;
using ConnectMonitor.Windows;

namespace ConnectMonitor.Tests;

/// <summary>
/// Process selection and socket-table parsing. The tables are built as raw bytes, so the
/// byte order, the truncation rule and the state mapping are checked without any live
/// socket or process.
/// </summary>
public sealed class SnapshotTests
{
    private static readonly byte[] Loopback = { 127, 0, 0, 1 };
    private static readonly byte[] AnyAddress = { 0, 0, 0, 0 };
    private static readonly byte[] RemoteAddress = { 198, 18, 5, 119 };

    [Fact]
    public void FilterMatchesNameWithoutCase()
    {
        var rows = new List<ProcessRow>
        {
            Process(100, 1, "Launcher.exe"),
            Process(101, 1, "explorer.exe"),
        };

        var found = ProcessFilter.FindByNeedle("launcher", rows);

        TestAssert.AreEqual(1, found.Count, "one process matches the needle");
        TestAssert.IsTrue(found.Contains(100), "the matching pid is selected");
    }

    [Fact]
    public void FilterMatchesExecutablePath()
    {
        var rows = new List<ProcessRow>
        {
            Process(200, 1, "game.exe", @"C:\Games\Launcher\game.exe"),
            Process(201, 1, "other.exe", @"C:\Tools\other.exe"),
        };

        var found = ProcessFilter.FindByNeedle("launcher", rows);

        TestAssert.AreEqual(1, found.Count, "the path match selects exactly one process");
        TestAssert.IsTrue(found.Contains(200), "the pid found by path is selected");
    }

    [Fact]
    public void FilterWithEmptyNeedleSelectsNothing()
    {
        var rows = new List<ProcessRow> { Process(300, 1, "anything.exe") };

        TestAssert.AreEqual(0, ProcessFilter.FindByNeedle("   ", rows).Count, "blank needle selects nothing");
        TestAssert.AreEqual(0, ProcessFilter.FindByNeedle(null, rows).Count, "null needle selects nothing");
    }

    [Fact]
    public void DescendantsAppearOnlyWhenRequested()
    {
        var rows = new List<ProcessRow>
        {
            Process(400, 1, "launcher.exe"),
            Process(401, 400, "child.exe"),
            Process(402, 401, "grandchild.exe"),
            Process(403, 1, "unrelated.exe"),
        };
        var target = ProcessFilter.FindByNeedle("launcher", rows);

        var withoutChildren = ProcessFilter.BuildTrackedSet(target, rows, includeChildren: false);
        TestAssert.AreEqual(1, withoutChildren.Count, "children are excluded when the option is off");

        var withChildren = ProcessFilter.BuildTrackedSet(target, rows, includeChildren: true);
        TestAssert.AreEqual(3, withChildren.Count, "target and two descendants are tracked");
        TestAssert.IsTrue(withChildren.Contains(402), "the grandchild is tracked");
        TestAssert.IsFalse(withChildren.Contains(403), "an unrelated process is not tracked");
    }

    [Fact]
    public void DescendantWalkTerminatesOnCycle()
    {
        // A reused pid can produce a loop in the parent links: 500 -> 501 -> 500.
        var rows = new List<ProcessRow>
        {
            Process(500, 501, "a.exe"),
            Process(501, 500, "b.exe"),
        };

        var found = ProcessFilter.CollectDescendants(new[] { 500 }, rows);

        TestAssert.IsTrue(found.Contains(501), "the child of the starting pid is found");
        TestAssert.AreEqual(1, found.Count, "the walk visits every pid once");
    }

    [Fact]
    public void ExecutablePathOfThisProcessIsCleanAndFilterable()
    {
        // The native call once returned UTF-16 bytes read as ANSI, so every path carried
        // interleaved nulls and the window showed only its first half.
        var source = new ProcessSnapshotSource();
        var rows = source.ReadAsync(CancellationToken.None).GetAwaiter().GetResult();
        var expected = Environment.ProcessPath;
        TestAssert.IsNotNull(expected, "the process path of the test runner is known");
        var row = rows.FirstOrDefault(candidate => candidate.Pid == Environment.ProcessId);
        TestAssert.IsNotNull(row, "the scan sees the test process itself");
        TestAssert.IsNotNull(row!.ExecutablePath, "the own executable path is readable");
        TestAssert.IsFalse(row.ExecutablePath!.Contains('\0', StringComparison.Ordinal), "the path carries no null characters");
        TestAssert.IsTrue(string.Equals(expected, row.ExecutablePath, StringComparison.OrdinalIgnoreCase), "the path equals the one .NET reports: " + row.ExecutablePath);

        var directory = Path.GetDirectoryName(expected!) ?? string.Empty;
        var found = ProcessFilter.FindByNeedle(directory, rows);
        TestAssert.IsTrue(found.Contains(Environment.ProcessId), "a filter by a directory of the path finds the process");
    }
    [Fact]
    public void NameMapNamesOnlyTheTrackedPids()
    {
        var rows = new List<ProcessRow>
        {
            Process(400, 1, "launcher.exe"),
            Process(401, 400, "child.exe"),
            Process(403, 1, "unrelated.exe"),
            new ProcessRow(404, 1, string.Empty, null, null),
        };
        var tracked = new HashSet<int> { 400, 401, 404 };

        var names = ProcessFilter.NameMap(rows, tracked);

        TestAssert.AreEqual("launcher.exe", names[400], "the target keeps its name");
        TestAssert.AreEqual("child.exe", names[401], "the child keeps its name");
        TestAssert.IsFalse(names.ContainsKey(403), "a process outside the tracked set is left out");
        TestAssert.IsFalse(names.ContainsKey(404), "a row without a name adds nothing");
    }

    [Fact]
    public void TcpRowKeepsAddressPortStateAndOwner()
    {
        var table = TcpTable(TcpRow(5, Loopback, 50374, RemoteAddress, 443, 42));

        var rows = SocketSnapshotSource.ParseTcpTable(table);

        TestAssert.AreEqual(1, rows.Count, "one row is parsed");
        var row = rows[0];
        TestAssert.AreEqual(42, row.Pid, "the owner pid is read");
        TestAssert.AreEqual("127.0.0.1", row.LocalAddress.ToString(), "the local address is read in network order");
        TestAssert.AreEqual(50374, row.LocalPort, "the local port is swapped back from network order");
        TestAssert.AreEqual("198.18.5.119", row.RemoteAddress.ToString(), "the remote address is read in network order");
        TestAssert.AreEqual(443, row.RemotePort, "the remote port is swapped back from network order");
        TestAssert.AreEqual(TcpConnectionState.Established, row.State, "state 5 is established");
        TestAssert.AreEqual("connected", row.StateText, "established maps to connected");
        TestAssert.IsTrue(row.IsReportable, "an established outgoing row is reportable");
    }

    [Fact]
    public void PortIsReadFromNetworkOrderBytes()
    {
        // 443 is 0x01BB: the raw bytes are 01 BB, which a little-endian DWORD reads as 0xBB01.
        TestAssert.AreEqual(443, SocketSnapshotSource.ReadNetworkPort(0xBB01), "swap the low two bytes back");

        var table = TcpTable(TcpRow(3, Loopback, 51000, RemoteAddress, 443, 7));
        var rows = SocketSnapshotSource.ParseTcpTable(table);
        TestAssert.AreEqual(TcpConnectionState.SynSent, rows[0].State, "state 3 is syn sent");
        TestAssert.AreEqual("attempting", rows[0].StateText, "syn sent maps to attempting");
    }

    [Fact]
    public void ListenAndRowsWithoutRemotePortAreNotReportable()
    {
        var listen = SocketSnapshotSource.ParseTcpTable(TcpTable(TcpRow(2, AnyAddress, 8080, AnyAddress, 0, 9)))[0];
        TestAssert.AreEqual(TcpConnectionState.Listen, listen.State, "state 2 is listen");
        TestAssert.IsFalse(listen.IsReportable, "a listening socket is not an outgoing attempt");

        var noRemotePort = SocketSnapshotSource.ParseTcpTable(TcpTable(TcpRow(5, Loopback, 5000, RemoteAddress, 0, 9)))[0];
        TestAssert.IsFalse(noRemotePort.IsReportable, "a row without a remote port is not reported");

        var otherState = SocketSnapshotSource.ParseTcpTable(TcpTable(TcpRow(11, Loopback, 5001, RemoteAddress, 443, 9)))[0];
        TestAssert.IsFalse(otherState.IsReportable, "time-wait is not reported");
    }

    [Fact]
    public void UnknownTcpStateStaysUnknown()
    {
        var row = SocketSnapshotSource.ParseTcpTable(TcpTable(TcpRow(99, Loopback, 5000, RemoteAddress, 443, 1)))[0];

        TestAssert.AreEqual(TcpConnectionState.Unknown, row.State, "an undocumented state is not guessed");
        TestAssert.AreEqual("unknown", row.StateText, "an unknown state has no label");
        TestAssert.IsFalse(row.IsReportable, "an unknown state is not reported");
    }

    [Fact]
    public void TruncatedTcpTableIsAnErrorNotAnEmptyList()
    {
        var table = TcpTable(TcpRow(5, Loopback, 5000, RemoteAddress, 443, 1));
        var truncated = table.AsSpan(0, table.Length - 1).ToArray();

        var exception = TestAssert.Throws<SnapshotSourceException>(
            () => SocketSnapshotSource.ParseTcpTable(truncated),
            "a truncated TCP table must fail");

        TestAssert.IsTrue(
            exception.Message.Contains("truncated", StringComparison.OrdinalIgnoreCase),
            "the failure names the truncation");
    }

    [Fact]
    public void TcpTableWithoutARowCountIsAnError()
    {
        var exception = TestAssert.Throws<SnapshotSourceException>(
            () => SocketSnapshotSource.ParseTcpTable(new byte[3]),
            "a header shorter than four bytes must fail");

        TestAssert.IsTrue(
            exception.Message.Contains("no row count", StringComparison.Ordinal),
            "the failure says the row count is missing: " + exception.Message);
    }

    [Fact]
    public void TcpTableIgnoresTrailingBytesAfterTheRows()
    {
        // The API reports the allocated size, so the buffer can be longer than the rows in it.
        var table = TcpTable(TcpRow(5, Loopback, 50374, RemoteAddress, 443, 42));
        var padded = table.Concat(new byte[32]).ToArray();

        var rows = SocketSnapshotSource.ParseTcpTable(padded);

        TestAssert.AreEqual(1, rows.Count, "the reported row count decides how many rows are real");
        TestAssert.AreEqual(42, rows[0].Pid, "the row before the padding is read");
        TestAssert.AreEqual(50374, rows[0].LocalPort, "the local port survives the padding");
    }

    [Fact]
    public void UdpTableKeepsLocalEndpointAndOwner()
    {
        var table = UdpTable(Udp(Loopback, 5353, 77));

        var rows = SocketSnapshotSource.ParseUdpTable(table);

        TestAssert.AreEqual(1, rows.Count, "one UDP endpoint is parsed");
        TestAssert.AreEqual(77, rows[0].Pid, "the owner pid is read");
        TestAssert.AreEqual(5353, rows[0].LocalPort, "the local port is swapped back from network order");
        TestAssert.AreEqual("127.0.0.1", rows[0].LocalAddress.ToString(), "the local address is read");
    }

    [Fact]
    public void TruncatedUdpTableIsAnErrorNotAnEmptyList()
    {
        var table = UdpTable(Udp(Loopback, 5353, 77));
        var truncated = table.AsSpan(0, table.Length - 1).ToArray();

        var exception = TestAssert.Throws<SnapshotSourceException>(
            () => SocketSnapshotSource.ParseUdpTable(truncated),
            "a truncated UDP table must fail");

        TestAssert.IsTrue(
            exception.Message.Contains("truncated", StringComparison.OrdinalIgnoreCase),
            "the failure names the truncation");

        TestAssert.Throws<SnapshotSourceException>(
            () => SocketSnapshotSource.ParseUdpTable(Array.Empty<byte>()),
            "a table without a row count must fail");

        var shortHeader = TestAssert.Throws<SnapshotSourceException>(
            () => SocketSnapshotSource.ParseUdpTable(new byte[3]),
            "a header shorter than four bytes must fail");
        TestAssert.IsTrue(
            shortHeader.Message.Contains("no row count", StringComparison.Ordinal),
            "the failure says the row count is missing: " + shortHeader.Message);
    }

    [Fact]
    public void UdpTableIgnoresTrailingBytesAfterTheRows()
    {
        var table = UdpTable(Udp(Loopback, 5353, 77));
        var padded = table.Concat(new byte[16]).ToArray();

        var rows = SocketSnapshotSource.ParseUdpTable(padded);

        TestAssert.AreEqual(1, rows.Count, "the reported row count decides how many endpoints are real");
        TestAssert.AreEqual(77, rows[0].Pid, "the endpoint before the padding is read");
        TestAssert.AreEqual(5353, rows[0].LocalPort, "the port survives the padding");
    }

    [Fact]
    public void PollGateAllowsOnePollAtATime()
    {
        var gate = new PollGate();

        TestAssert.IsTrue(gate.TryEnter(), "the first poll starts");
        TestAssert.IsFalse(gate.TryEnter(), "a second poll is refused while the first runs");

        gate.Exit();
        TestAssert.IsTrue(gate.TryEnter(), "the poll starts again after the first finished");
    }

    [Fact]
    public void ProcessKeyNeedsAStartTime()
    {
        var withTime = Process(500, 1, "a.exe", started: new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero));
        var withoutTime = Process(501, 1, "b.exe");

        TestAssert.IsTrue(ProcessFilter.TryGetKey(withTime, out var key), "a known start time gives a key");
        TestAssert.AreEqual(500, key.Pid, "the key keeps the pid");
        TestAssert.IsFalse(ProcessFilter.TryGetKey(withoutTime, out _), "a missing start time cannot identify an instance");
    }

    [Fact]
    public void TableReadStopsAfterBoundedRetries()
    {
        var attempts = 0;
        SocketSnapshotSource.TableSizeQuery sizeQuery = (ref uint size) =>
        {
            size = 64;
            return 122;
        };
        SocketSnapshotSource.TableRead read = (IntPtr buffer, ref uint size) =>
        {
            attempts++;
            size = 64;
            return 122;
        };

        var exception = TestAssert.Throws<SnapshotSourceException>(
            () => SocketSnapshotSource.ReadTableCore(sizeQuery, read, maxAttempts: 3),
            "a table that keeps asking for a bigger buffer must fail");

        TestAssert.AreEqual(3, attempts, "the number of attempts is finite");
        TestAssert.IsTrue(
            exception.Message.Contains("after 3 attempts", StringComparison.Ordinal),
            "the failure names the attempt limit");
    }

    [Fact]
    public void TableReadRetriesOnceWhenTheTableGrew()
    {
        var attempts = 0;
        SocketSnapshotSource.TableSizeQuery sizeQuery = (ref uint size) =>
        {
            size = 64;
            return 122;
        };
        SocketSnapshotSource.TableRead read = (IntPtr buffer, ref uint size) =>
        {
            attempts++;
            size = 128;
            return attempts == 1 ? 122u : 0u;
        };

        var bytes = SocketSnapshotSource.ReadTableCore(sizeQuery, read);

        TestAssert.AreEqual(2, attempts, "the read is retried once with the size the API asked for");
        TestAssert.AreEqual(128, bytes.Length, "the retry returns the bigger table");
    }

    [Fact]
    public void TableReadReportsOtherFailuresImmediately()
    {
        var attempts = 0;
        SocketSnapshotSource.TableSizeQuery sizeQuery = (ref uint size) =>
        {
            size = 64;
            return 122;
        };
        SocketSnapshotSource.TableRead read = (IntPtr buffer, ref uint size) =>
        {
            attempts++;
            return 5;
        };

        var exception = TestAssert.Throws<SnapshotSourceException>(
            () => SocketSnapshotSource.ReadTableCore(sizeQuery, read),
            "a real failure is not retried");

        TestAssert.AreEqual(1, attempts, "a non-retryable code stops the loop");
        TestAssert.IsTrue(exception.Message.Contains("code 5", StringComparison.Ordinal), "the code is kept");
        TestAssert.AreEqual(5, exception.Code, "the exception carries the Win32 code");
    }

    private static ProcessRow Process(int pid, int parent, string name, string? path = null, DateTimeOffset? started = null)
    {
        return new ProcessRow(pid, parent, name, path, started);
    }

    private static byte[] TcpTable(params byte[][] rows) { var table = new byte[4 + rows.Sum(row => row.Length)]; BinaryPrimitives.WriteUInt32LittleEndian(table.AsSpan(0, 4), (uint)rows.Length); var offset = 4; foreach (var row in rows) { row.CopyTo(table, offset); offset += row.Length; } return table; }

    private static byte[] TcpRow(uint state, byte[] local, int localPort, byte[] remote, int remotePort, int pid)
    {
        var buffer = new byte[24];
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(0, 4), state);
        local.CopyTo(buffer, 4);
        WritePort(buffer.AsSpan(8, 4), localPort);
        remote.CopyTo(buffer, 12);
        WritePort(buffer.AsSpan(16, 4), remotePort);
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(20, 4), unchecked((uint)pid));
        return buffer;
    }

    private static byte[] Udp(byte[] address, int port, int pid)
    {
        var buffer = new byte[12];
        address.CopyTo(buffer, 0);
        WritePort(buffer.AsSpan(4, 4), port);
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(8, 4), unchecked((uint)pid));
        return buffer;
    }

    private static byte[] UdpTable(params byte[][] rows)
    {
        var table = new byte[4 + rows.Sum(row => row.Length)];
        BinaryPrimitives.WriteUInt32LittleEndian(table.AsSpan(0, 4), (uint)rows.Length);
        var offset = 4;
        foreach (var row in rows)
        {
            row.CopyTo(table, offset);
            offset += row.Length;
        }

        return table;
    }

    private static void WritePort(Span<byte> target, int port)
    {
        target[0] = (byte)(port >> 8);
        target[1] = (byte)(port & 0xFF);
    }
}


