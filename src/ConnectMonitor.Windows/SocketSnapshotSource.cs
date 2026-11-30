using System;
using System.Collections.Generic;
using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using ConnectMonitor.Core;

namespace ConnectMonitor.Windows;

/// <summary>
/// Socket tables through the IP Helper API: no netstat process, no text parsing.
///
/// The TCP table returns rows only (the reported size is the table size), while the UDP
/// table starts with a row count. Ports are stored in network byte order inside a DWORD,
/// so the low two bytes are swapped back; addresses are kept as the four raw bytes of the
/// row, which are already in network order.
/// </summary>
public sealed class SocketSnapshotSource : ISocketSnapshotSource
{
    private const uint ErrorInsufficientBuffer = 122;
    private const uint AfInet = 2;
    private const int TcpTableOwnerPidAll = 5;
    private const int UdpTableOwnerPid = 1;
    private const int TcpRowSize = 24;
    private const int UdpRowSize = 12;
    private const int MaxAttempts = 3;

    public Task<SocketSnapshot> ReadAsync(bool includeUdp, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.Run(() => Read(includeUdp), cancellationToken);
    }

    public static SocketSnapshot Read(bool includeUdp)
    {
        IReadOnlyList<TcpConnection> tcp = Array.Empty<TcpConnection>();
        IReadOnlyList<UdpEndpoint> udp = Array.Empty<UdpEndpoint>();
        string? error = null;
        var tcpFailed = false;
        var udpFailed = false;

        try
        {
            tcp = ReadTcp();
        }
        catch (SnapshotSourceException exception)
        {
            tcpFailed = true;
            error = "TCP: " + exception.Message;
        }

        if (includeUdp)
        {
            try
            {
                udp = ReadUdp();
            }
            catch (SnapshotSourceException exception)
            {
                udpFailed = true;
                error = error == null ? "UDP: " + exception.Message : error + "; UDP: " + exception.Message;
            }
        }

        if (tcpFailed && (!includeUdp || udpFailed))
        {
            throw new SnapshotSourceException(error ?? "socket snapshot failed");
        }

        return new SocketSnapshot(tcp, udp, error)
        {
            TcpFailed = tcpFailed,
            UdpFailed = udpFailed,
        };
    }

    private static IReadOnlyList<TcpConnection> ReadTcp()
    {
        var table = ReadTable(Native.GetExtendedTcpTable, TcpTableOwnerPidAll);
        return ParseTcpTable(table);
    }

    private static IReadOnlyList<UdpEndpoint> ReadUdp()
    {
        var table = ReadTable(Native.GetExtendedUdpTable, UdpTableOwnerPid);
        return ParseUdpTable(table);
    }

    /// <summary>
    /// Rows of the MIB_TCPTABLE_OWNER_PID table: a row count first, then the rows.
    /// The API leaves the reported size at the allocated size, so the count decides how
    /// many rows are real and trailing padding is ignored.
    /// </summary>
    public static IReadOnlyList<TcpConnection> ParseTcpTable(ReadOnlySpan<byte> table)
    {
        if (table.Length < 4)
        {
            throw new SnapshotSourceException("TCP table is truncated: it has no row count");
        }

        var count = BinaryPrimitives.ReadUInt32LittleEndian(table);
        var required = 4 + (long)count * TcpRowSize;
        if (table.Length < required)
        {
            throw new SnapshotSourceException(
                "TCP table is truncated: " + count + " rows need " + required + " bytes, got " + table.Length);
        }

        var rows = new List<TcpConnection>((int)count);
        for (var index = 0; index < count; index++)
        {
            var row = table.Slice(4 + index * TcpRowSize, TcpRowSize);
            var state = MapTcpState(BinaryPrimitives.ReadUInt32LittleEndian(row));
            var localAddress = new IPAddress(row.Slice(4, 4).ToArray());
            var localPort = ReadNetworkPort(BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(8, 4)));
            var remoteAddress = new IPAddress(row.Slice(12, 4).ToArray());
            var remotePort = ReadNetworkPort(BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(16, 4)));
            var pid = unchecked((int)BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(20, 4)));
            rows.Add(new TcpConnection(pid, localAddress, localPort, remoteAddress, remotePort, state));
        }

        return rows;
    }

    /// <summary>Local UDP endpoints: count header first, then address, port and owner pid.</summary>
    public static IReadOnlyList<UdpEndpoint> ParseUdpTable(ReadOnlySpan<byte> table)
    {
        if (table.Length < 4)
        {
            throw new SnapshotSourceException("UDP table is truncated: it has no row count");
        }

        var count = BinaryPrimitives.ReadUInt32LittleEndian(table);
        var required = 4 + (long)count * UdpRowSize;
        if (table.Length < required)
        {
            throw new SnapshotSourceException(
                "UDP table is truncated: " + count + " rows need " + required + " bytes, got " + table.Length);
        }

        var rows = new List<UdpEndpoint>((int)count);
        for (var index = 0; index < count; index++)
        {
            var row = table.Slice(4 + index * UdpRowSize, UdpRowSize);
            var localAddress = new IPAddress(row.Slice(0, 4).ToArray());
            var localPort = ReadNetworkPort(BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(4, 4)));
            var pid = unchecked((int)BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(8, 4)));
            rows.Add(new UdpEndpoint(pid, localAddress, localPort));
        }

        return rows;
    }

    /// <summary>Port from the low two bytes of a network-order DWORD.</summary>
    public static int ReadNetworkPort(uint value)
    {
        var low = (ushort)(value & 0xFFFF);
        return (ushort)(((low & 0xFF) << 8) | ((low >> 8) & 0xFF));
    }

    /// <summary>MIB_TCP_STATE value -> state. Values outside the documented range stay unknown.</summary>
    public static TcpConnectionState MapTcpState(uint value)
    {
        return value switch
        {
            1 => TcpConnectionState.Closed,
            2 => TcpConnectionState.Listen,
            3 => TcpConnectionState.SynSent,
            4 => TcpConnectionState.SynReceived,
            5 => TcpConnectionState.Established,
            6 => TcpConnectionState.FinWait1,
            7 => TcpConnectionState.FinWait2,
            8 => TcpConnectionState.CloseWait,
            9 => TcpConnectionState.Closing,
            10 => TcpConnectionState.LastAck,
            11 => TcpConnectionState.TimeWait,
            12 => TcpConnectionState.DeleteTcb,
            _ => TcpConnectionState.Unknown,
        };
    }

    private static byte[] ReadTable(TableFunction function, int tableClass)
    {
        return ReadTableCore(
            (ref uint size) => function(IntPtr.Zero, ref size, false, AfInet, tableClass, 0),
            (IntPtr buffer, ref uint size) => function(buffer, ref size, false, AfInet, tableClass, 0));
    }

    /// <summary>
    /// Bounded read of a variable-size table: ask for the size, allocate, read, and retry a
    /// finite number of times when the table grew again. A source is never polled forever.
    /// </summary>
    public static byte[] ReadTableCore(TableSizeQuery sizeQuery, TableRead read, int maxAttempts = MaxAttempts)
    {
        if (sizeQuery == null)
        {
            throw new ArgumentNullException(nameof(sizeQuery));
        }

        if (read == null)
        {
            throw new ArgumentNullException(nameof(read));
        }

        if (maxAttempts < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(maxAttempts), "at least one attempt is required");
        }

        uint size = 0;
        var code = sizeQuery(ref size);
        if (code == 0 && size < 4)
        {
            return Array.Empty<byte>();
        }

        if (code != 0 && code != ErrorInsufficientBuffer)
        {
            throw new SnapshotSourceException("table size query failed with code " + code, (int)code);
        }

        for (var attempt = 0; attempt < maxAttempts; attempt++)
        {
            if (size < 4)
            {
                return Array.Empty<byte>();
            }

            var buffer = Marshal.AllocHGlobal((int)size);
            try
            {
                var actual = size;
                code = read(buffer, ref actual);
                if (code == 0)
                {
                    var bytes = new byte[actual];
                    Marshal.Copy(buffer, bytes, 0, (int)actual);
                    return bytes;
                }

                if (code != ErrorInsufficientBuffer)
                {
                    throw new SnapshotSourceException("table read failed with code " + code, (int)code);
                }

                // The table grew between the size query and the read: try again with the
                // size the API just asked for.
                size = actual;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }

        throw new SnapshotSourceException("table kept changing size after " + maxAttempts + " attempts");
    }

    /// <summary>Asks the API how many bytes the table needs; returns the Win32 code.</summary>
    public delegate uint TableSizeQuery(ref uint size);

    /// <summary>Reads the table into the buffer and reports the Win32 code.</summary>
    public delegate uint TableRead(IntPtr buffer, ref uint size);

    private delegate uint TableFunction(IntPtr table, ref uint size, bool order, uint family, int tableClass, uint reserved);

    private static class Native
    {
        [DllImport("iphlpapi.dll", SetLastError = true)]
        internal static extern uint GetExtendedTcpTable(
            IntPtr table,
            ref uint size,
            [MarshalAs(UnmanagedType.Bool)] bool order,
            uint family,
            int tableClass,
            uint reserved);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        internal static extern uint GetExtendedUdpTable(
            IntPtr table,
            ref uint size,
            [MarshalAs(UnmanagedType.Bool)] bool order,
            uint family,
            int tableClass,
            uint reserved);
    }
}

