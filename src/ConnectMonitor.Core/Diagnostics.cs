using System;
using System.Collections.Generic;
using System.Globalization;

namespace ConnectMonitor.Core;

/// <summary>
/// Counters of the live trace. System losses and the consumer's own gaps are kept apart,
/// because they mean different things: the first is the trace dropping events, the second
/// is this process not reading them fast enough.
/// </summary>
public sealed record TraceLostCounters(
    ulong SessionEventsLost,
    ulong SessionRealTimeBuffersLost,
    ulong ConsumerEventsLost);

/// <summary>Immutable view of the session diagnostics.</summary>
public sealed record DiagnosticsSnapshot(
    long ProcessScans,
    long ProcessScanFailures,
    long TcpSnapshots,
    long TcpFailures,
    long UdpSnapshots,
    long UdpFailures,
    long QueueDrops,
    TraceLostCounters? EventCounters,
    string? LastError)
{
    /// <summary>True when any counter proves that something was lost or had to be dropped.</summary>
    public bool HasLosses
    {
        get
        {
            if (QueueDrops > 0)
            {
                return true;
            }

            return EventCounters is { } counters
                && (counters.SessionEventsLost > 0 || counters.SessionRealTimeBuffersLost > 0 || counters.ConsumerEventsLost > 0);
        }
    }

    /// <summary>
    /// Lines for the status area. Source failures, system losses and this program's own
    /// drops are named apart; a counter that was never read says "not measured" instead of
    /// showing a zero that would look like "nothing was lost".
    /// </summary>
    public IReadOnlyList<string> ToLines()
    {
        var lines = new List<string>
        {
            string.Format(
                CultureInfo.InvariantCulture,
                "Sources: process scans {0} (failed {1}), TCP snapshots {2} (failed {3}), UDP snapshots {4} (failed {5})",
                ProcessScans,
                ProcessScanFailures,
                TcpSnapshots,
                TcpFailures,
                UdpSnapshots,
                UdpFailures),
            EventCounters is { } counters
                ? string.Format(
                    CultureInfo.InvariantCulture,
                    "Trace loss: system {0}, buffers {1}, consumer {2}",
                    counters.SessionEventsLost,
                    counters.SessionRealTimeBuffersLost,
                    counters.ConsumerEventsLost)
                : "Trace loss: not measured (the event source is not attached)",
            string.Format(CultureInfo.InvariantCulture, "Journal queue drops: {0}", QueueDrops),
        };

        if (QueueDrops > 0)
        {
            lines.Add("Journal queue drops: lines were dropped by this program; that is not a connection result.");
        }

        if (LastError != null)
        {
            lines.Add("Last source error: " + LastError);
        }

        return lines;
    }
}

/// <summary>
/// Collects source failures and drops separately from connection outcomes, so the journal
/// and the export can say "the snapshot failed" without pretending that nothing was found.
/// </summary>
public sealed class Diagnostics
{
    private readonly object _sync = new();
    private long _processScans;
    private long _processScanFailures;
    private long _tcpSnapshots;
    private long _tcpFailures;
    private long _udpSnapshots;
    private long _udpFailures;
    private long _queueDrops;
    private string? _lastError;
    private TraceLostCounters? _eventCounters;

    public void ProcessScanSucceeded()
    {
        lock (_sync)
        {
            _processScans++;
        }
    }

    public void ProcessScanFailed(string message)
    {
        lock (_sync)
        {
            _processScans++;
            _processScanFailures++;
            _lastError = message;
        }
    }

    public void TcpSnapshotSucceeded()
    {
        lock (_sync)
        {
            _tcpSnapshots++;
        }
    }

    public void TcpSnapshotFailed(string message)
    {
        lock (_sync)
        {
            _tcpSnapshots++;
            _tcpFailures++;
            _lastError = message;
        }
    }

    public void UdpSnapshotSucceeded()
    {
        lock (_sync)
        {
            _udpSnapshots++;
        }
    }

    public void UdpSnapshotFailed(string message)
    {
        lock (_sync)
        {
            _udpSnapshots++;
            _udpFailures++;
            _lastError = message;
        }
    }

    /// <summary>The window could not take a line in time; the count is not a source failure.</summary>
    public void QueueDropped()
    {
        lock (_sync)
        {
            _queueDrops++;
        }
    }

    /// <summary>Latest counters of the trace session, or null when they are not available.</summary>
    public void UpdateEventCounters(TraceLostCounters? counters)
    {
        lock (_sync)
        {
            _eventCounters = counters;
        }
    }

    public DiagnosticsSnapshot Snapshot()
    {
        lock (_sync)
        {
            return new DiagnosticsSnapshot(
                _processScans,
                _processScanFailures,
                _tcpSnapshots,
                _tcpFailures,
                _udpSnapshots,
                _udpFailures,
                _queueDrops,
                _eventCounters,
                _lastError);
        }
    }
}
