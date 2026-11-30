using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace ConnectMonitor.Core;

/// <summary>One process as seen in a single scan.</summary>
/// <param name="Pid">Process id.</param>
/// <param name="ParentPid">Parent process id as reported by the system.</param>
/// <param name="Name">Executable file name without a path.</param>
/// <param name="ExecutablePath">Full path when it was readable; null when access was denied.</param>
/// <param name="StartedAt">Creation time when it was readable; null otherwise.</param>
public sealed record ProcessRow(int Pid, int ParentPid, string Name, string? ExecutablePath, DateTimeOffset? StartedAt);

/// <summary>
/// Identity of one running instance. A bare pid is reused by the system, so anything
/// that has to survive a restart of the process uses the pid together with the start time.
/// </summary>
public readonly record struct ProcessKey(int Pid, DateTimeOffset StartedAt);

/// <summary>TCP states the monitor reports. Only these two mean "an attempt worth showing".</summary>
public enum TcpConnectionState
{
    Unknown = 0,
    SynSent = 1,
    Established = 2,

    // The remaining states are recognised so they can be excluded explicitly instead of
    // being mistaken for an unknown value by the journal.
    Closed = 3,
    Listen = 4,
    SynReceived = 5,
    FinWait1 = 6,
    FinWait2 = 7,
    CloseWait = 8,
    Closing = 9,
    LastAck = 10,
    TimeWait = 11,
    DeleteTcb = 12,
}

/// <summary>One TCP row of the owner-pid table.</summary>
public sealed record TcpConnection(
    int Pid,
    System.Net.IPAddress LocalAddress,
    int LocalPort,
    System.Net.IPAddress RemoteAddress,
    int RemotePort,
    TcpConnectionState State)
{
    /// <summary>True when the row is an outgoing attempt or a live connection worth a line.</summary>
    public bool IsReportable => State is TcpConnectionState.SynSent or TcpConnectionState.Established && RemotePort > 0;

    public string StateText => State switch
    {
        TcpConnectionState.Established => "connected",
        TcpConnectionState.SynSent => "attempting",
        _ => "unknown",
    };
}

/// <summary>One local UDP endpoint. Windows reports no peer and no state for it.</summary>
public sealed record UdpEndpoint(int Pid, System.Net.IPAddress LocalAddress, int LocalPort);

/// <summary>
/// One snapshot of the socket tables. <paramref name="Error"/> is set when one of the
/// two tables could not be read: an empty list with an error is not "nothing found",
/// it is "the source failed for this part".
/// </summary>
public sealed record SocketSnapshot(
    IReadOnlyList<TcpConnection> Tcp,
    IReadOnlyList<UdpEndpoint> Udp,
    string? Error)
{
    /// <summary>The TCP table could not be read; the UDP rows, if any, are still usable.</summary>
    public bool TcpFailed { get; init; }

    /// <summary>The UDP table could not be read; the TCP rows, if any, are still usable.</summary>
    public bool UdpFailed { get; init; }
}

/// <summary>A data source failed. An empty successful result and a failure are different states.</summary>
public sealed class SnapshotSourceException : Exception
{
    public SnapshotSourceException(string message, int code = 0)
        : base(message)
    {
        Code = code;
    }

    /// <summary>Win32 error code when the failure came from the system.</summary>
    public int Code { get; }
}

public interface IProcessSnapshotSource
{
    Task<IReadOnlyList<ProcessRow>> ReadAsync(CancellationToken cancellationToken);
}

public interface ISocketSnapshotSource
{
    /// <summary>Reads the TCP table and, when <paramref name="includeUdp"/> is set, the UDP table.</summary>
    Task<SocketSnapshot> ReadAsync(bool includeUdp, CancellationToken cancellationToken);
}

/// <summary>
/// Allows at most one poll of a source in flight. A busy source reports "busy" instead of
/// queueing another native call behind the first one.
/// </summary>
public sealed class PollGate
{
    private int _busy;

    public bool TryEnter()
    {
        return Interlocked.CompareExchange(ref _busy, 1, 0) == 0;
    }

    public void Exit()
    {
        Interlocked.Exchange(ref _busy, 0);
    }
}
