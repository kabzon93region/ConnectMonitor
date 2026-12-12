using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace ConnectMonitor.Core;

/// <summary>
/// What the user starts: the filter that selects processes, how often to look, and which
/// optional sources are on.
/// </summary>
public sealed record SessionRequest(
    string Filter,
    TimeSpan Interval,
    bool IncludeChildren,
    bool IncludeUdp)
{
    public static TimeSpan MinimumInterval => TimeSpan.FromMilliseconds(500);

    public static TimeSpan MaximumInterval => TimeSpan.FromSeconds(60);
}

public enum SessionStartStatus
{
    Started,
    AlreadyRunning,
}

/// <summary>Result of a start attempt; a refusal carries no banner because nothing started.</summary>
public sealed record SessionStartResult(SessionStartStatus Status, IReadOnlyList<JournalEntry> Banner)
{
    public bool Started => Status == SessionStartStatus.Started;
}

/// <summary>Result of a stop attempt; a timed-out stop keeps the session so a second one cannot overlap it.</summary>
public sealed record SessionStopResult(bool Stopped, string? Error);

/// <summary>
/// One running collection session: on every cycle it re-reads the process list (a restarted
/// target and a late child are found again, as the Python version does), polls the socket
/// tables, drains the normalized trace events into the journal, and reports failures and
/// drops without turning them into connection outcomes.
///
/// Only one session can run at a time. <see cref="Start"/> refuses a second one while the
/// first is still running, and a stop that does not finish inside its timeout reports the
/// error and leaves the session in place instead of pretending it stopped.
/// </summary>
public sealed class MonitorSession : IDisposable
{
    private const int DefaultQueueCapacity = 4096;
    private const int EventsPerCycle = 512;

    /// <summary>
    /// A trace can lose events for minutes on end. The loss is real and stays in the journal,
    /// but one line per window keeps it readable; the total is repeated on the next line and
    /// flushed at the stop, so no drop goes unreported.
    /// </summary>
    private static readonly TimeSpan LossLineInterval = TimeSpan.FromSeconds(10);

    private readonly Journal _journal;
    private readonly Diagnostics _diagnostics;
    private readonly IProcessSnapshotSource _processes;
    private readonly ISocketSnapshotSource _sockets;
    private readonly Func<DateTimeOffset> _clock;
    private readonly int _queueCapacity;
    private readonly PollGate _processGate;
    private readonly ConcurrentQueue<EtwObservation> _events = new();
    private readonly object _sync = new();

    private CancellationTokenSource? _cancel;
    private Task? _loop;
    private SessionRequest? _request;
    private ConnectEvidence? _connects;
    private DnsEvidence? _dns;
    private TraceLostCounters? _lastCounters;
    private TraceLostCounters? _reportedCounters;
    private bool _countersKnown;
    private DateTimeOffset _lossLineAt;
    private bool _lossLinePending;
    private DateTimeOffset _startedAt;
    private ProcessTrack _track = new(new HashSet<int>(), new HashSet<int>());
    private IReadOnlyDictionary<int, ProcessKey> _keys = new Dictionary<int, ProcessKey>();
    private int[] _targetPids = Array.Empty<int>();
    private int[] _trackedPids = Array.Empty<int>();
    private IReadOnlyDictionary<int, string> _names = new Dictionary<int, string>();
    private readonly HashSet<int> _seenTargets = new();
    private long _cycles;
    private int _active;
    private bool _running;
    private bool _disposed;

    public MonitorSession(
        Journal journal,
        Diagnostics diagnostics,
        IProcessSnapshotSource processes,
        ISocketSnapshotSource sockets,
        Func<DateTimeOffset>? clock = null,
        int queueCapacity = DefaultQueueCapacity,
        PollGate? processGate = null)
    {
        _journal = journal ?? throw new ArgumentNullException(nameof(journal));
        _diagnostics = diagnostics ?? throw new ArgumentNullException(nameof(diagnostics));
        _processes = processes ?? throw new ArgumentNullException(nameof(processes));
        _sockets = sockets ?? throw new ArgumentNullException(nameof(sockets));
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _queueCapacity = Math.Max(1, queueCapacity);
        _processGate = processGate ?? new PollGate();
    }

    public bool IsRunning
    {
        get
        {
            lock (_sync)
            {
                return _running;
            }
        }
    }

    public SessionRequest? Request
    {
        get
        {
            lock (_sync)
            {
                return _request;
            }
        }
    }

    public DateTimeOffset StartedAt
    {
        get
        {
            lock (_sync)
            {
                return _startedAt;
            }
        }
    }

    /// <summary>Completed poll cycles; a failing cycle still counts as a cycle.</summary>
    public long Cycles => Interlocked.Read(ref _cycles);

    /// <summary>Reportable sockets of the last completed cycle.</summary>
    public int LastActive => Volatile.Read(ref _active);

    /// <summary>Events waiting to be turned into lines.</summary>
    public int PendingEvents => _events.Count;

    /// <summary>Targets of the last process scan.</summary>
    public IReadOnlyList<int> TargetPids => Volatile.Read(ref _targetPids);

    /// <summary>Every pid that was a target during this session; the export names them all.</summary>
    public IReadOnlyList<int> SeenTargetPids
    {
        get
        {
            lock (_sync)
            {
                return _seenTargets.OrderBy(pid => pid).ToArray();
            }
        }
    }

    /// <summary>Targets and their descendants of the last process scan.</summary>
    public IReadOnlyList<int> TrackedPids => Volatile.Read(ref _trackedPids);

    /// <summary>
    /// Names of the tracked pids from the last process scan, so the window can show the
    /// executable next to its pid. An unknown pid is simply absent.
    /// </summary>
    public IReadOnlyDictionary<int, string> ProcessNames => Volatile.Read(ref _names);

    public DiagnosticsSnapshot Diagnostics => _diagnostics.Snapshot();

    /// <summary>Starts a session, or refuses when one is already running.</summary>
    public SessionStartResult Start(SessionRequest request)
    {
        if (request == null)
        {
            throw new ArgumentNullException(nameof(request));
        }

        if (request.Interval < SessionRequest.MinimumInterval || request.Interval > SessionRequest.MaximumInterval)
        {
            throw new ArgumentOutOfRangeException(
                nameof(request),
                string.Format(
                    CultureInfo.InvariantCulture,
                    "the interval must be between {0} ms and {1} s",
                    SessionRequest.MinimumInterval.TotalMilliseconds.ToString(CultureInfo.InvariantCulture),
                    SessionRequest.MaximumInterval.TotalSeconds.ToString(CultureInfo.InvariantCulture)));
        }

        lock (_sync)
        {
            if (_disposed)
            {
                throw new ObjectDisposedException(nameof(MonitorSession));
            }

            if (_running)
            {
                return new SessionStartResult(SessionStartStatus.AlreadyRunning, Array.Empty<JournalEntry>());
            }

            _request = request;
            _startedAt = _clock();
            _connects = new ConnectEvidence(_startedAt);
            _dns = new DnsEvidence(now: () => _clock());
            _lastCounters = null;
            _reportedCounters = null;
            _countersKnown = false;
            _lossLinePending = false;
            _track = new ProcessTrack(new HashSet<int>(), new HashSet<int>());
            _keys = new Dictionary<int, ProcessKey>();
            _targetPids = Array.Empty<int>();
            _trackedPids = Array.Empty<int>();
            _names = new Dictionary<int, string>();
            lock (_sync)
            {
                _seenTargets.Clear();
            }
            Interlocked.Exchange(ref _cycles, 0);
            Interlocked.Exchange(ref _active, 0);
            while (_events.TryDequeue(out _))
            {
                // A stopped session cannot inherit events of the previous one.
            }

            _cancel = new CancellationTokenSource();
            _running = true;
            var cancel = _cancel;

            // Python starts every session with an empty journal; keeping the old lines would
            // mix two sessions and make the export claim lines of an earlier run.
            _journal.Clear();
            var banner = _journal.BeginSession(
                request.Filter,
                request.Interval,
                request.IncludeChildren,
                request.IncludeUdp);
            _loop = Task.Run(() => RunAsync(request, cancel.Token));
            return new SessionStartResult(SessionStartStatus.Started, banner);
        }
    }

    /// <summary>Stops the session and waits for the poll task, at most <paramref name="timeout"/>.</summary>
    public async Task<SessionStopResult> StopAsync(TimeSpan timeout)
    {
        CancellationTokenSource? cancel;
        Task? loop;
        lock (_sync)
        {
            if (!_running)
            {
                return new SessionStopResult(true, null);
            }

            cancel = _cancel;
            loop = _loop;
        }

        cancel?.Cancel();
        if (loop != null)
        {
            var finished = await Task.WhenAny(loop, Task.Delay(timeout)).ConfigureAwait(false) == loop;
            if (!finished)
            {
                return new SessionStopResult(
                    false,
                    string.Format(
                        CultureInfo.InvariantCulture,
                        "session stop timed out after {0} s; the session is still running",
                        timeout.TotalSeconds.ToString("0.###", CultureInfo.InvariantCulture)));
            }

            try
            {
                await loop.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // A cancelled poll is the normal way the loop ends.
            }
        }

        DrainEvents(flushAll: true);
        lock (_sync)
        {
            // A drop measured inside the current window has no line yet: the stop writes it so
            // the total is never lost with the window.
            if (_lossLinePending && _lastCounters != null)
            {
                WriteLossLine(_lastCounters, _clock());
            }

            _running = false;
            _loop = null;
            _cancel = null;
            _request = null;
        }

        cancel?.Dispose();
        return new SessionStopResult(true, null);
    }

    /// <summary>
    /// Hands one normalized event to the session without blocking the trace thread. A full
    /// queue is counted as a drop and is never shown as a connection result.
    /// </summary>
    public bool TryEnqueue(EtwObservation observation)
    {
        if (observation == null)
        {
            throw new ArgumentNullException(nameof(observation));
        }

        if (!IsRunning)
        {
            return false;
        }

        if (_events.Count >= _queueCapacity)
        {
            _diagnostics.QueueDropped();
            return false;
        }

        _events.Enqueue(observation);
        return true;
    }

    /// <summary>
    /// Applies the trace counters. A counter that grew means the trace lost events, so every
    /// endpoint owner learned in this session stops being trusted; a trace that is already
    /// lossy on the first read counts as a loss too.
    /// </summary>
    public void UpdateEventCounters(TraceLostCounters? counters)
    {
        if (counters == null)
        {
            lock (_sync)
            {
                // The counters cannot be read right now. The next readable value has to refresh
                // the diagnostics even when it did not grow, so "not measured" is not final.
                _countersKnown = false;
                _diagnostics.UpdateEventCounters(null);
            }

            return;
        }

        // One critical section covers the comparison, the owner reset, the diagnostics and the
        // journal line: two callers therefore cannot reorder the reported losses or leave the
        // diagnostics behind the newest counters.
        lock (_sync)
        {
            var previous = _lastCounters;
            if (previous != null && (Decreased(counters, previous) || !Grew(counters, previous)))
            {
                if (!_countersKnown)
                {
                    // Measured again with the same values: nothing was lost in between, but the
                    // diagnostics have to leave the state "not measured".
                    _countersKnown = true;
                    _diagnostics.UpdateEventCounters(counters);
                }

                // A stale, partial or repeated read from a second caller adds nothing else.
                return;
            }

            _countersKnown = true;
            _lastCounters = counters;
            var lost = previous == null
                ? counters.SessionEventsLost > 0 || counters.SessionRealTimeBuffersLost > 0 || counters.ConsumerEventsLost > 0
                : true;

            if (lost)
            {
                _connects?.HandleLostEvents();
                _dns?.HandleLostEvents();
            }

            _diagnostics.UpdateEventCounters(counters);

            if (!lost)
            {
                return;
            }

            var now = _clock();
            if (_reportedCounters != null && now - _lossLineAt < LossLineInterval)
            {
                // The owners were reset above already; only the journal line waits for the end of
                // the window, and the stop flushes it.
                _lossLinePending = true;
                return;
            }

            WriteLossLine(counters, now);
        }
    }

    /// <summary>
    /// Writes the loss line. The first one says what a loss means for the owners, the following
    /// ones carry the running total and the growth since the previous line. Called under
    /// <c>_sync</c> only.
    /// </summary>
    private void WriteLossLine(TraceLostCounters counters, DateTimeOffset now)
    {
        var first = _reportedCounters == null;
        var growth = first ? 0 : Growth(counters, _reportedCounters!);
        _reportedCounters = counters;
        _lossLineAt = now;
        _lossLinePending = false;

        if (first)
        {
            _journal.AddInfo(string.Format(
                CultureInfo.InvariantCulture,
                "Connection events lost: system lost={0} buffers={1} consumer={2}; socket owners from before the loss are not used.",
                counters.SessionEventsLost,
                counters.SessionRealTimeBuffersLost,
                counters.ConsumerEventsLost));
            return;
        }

        _journal.AddInfo(string.Format(
            CultureInfo.InvariantCulture,
            "Connection events lost: system lost={0} buffers={1} consumer={2} (+{3} since the previous line).",
            counters.SessionEventsLost,
            counters.SessionRealTimeBuffersLost,
            counters.ConsumerEventsLost,
            growth));
    }

    /// <summary>Counters that only grow, so the caller has already ruled out a decrease.</summary>
    private static ulong Growth(TraceLostCounters next, TraceLostCounters previous)
    {
        return (next.SessionEventsLost - previous.SessionEventsLost)
            + (next.SessionRealTimeBuffersLost - previous.SessionRealTimeBuffersLost)
            + (next.ConsumerEventsLost - previous.ConsumerEventsLost);
    }

    /// <summary>
    /// The user clears the window: the lines, the repeat maps, the proven names and the pids
    /// already named in the export go away, exactly like the Python reset. The diagnostics and
    /// the trace counters stay: a clear must not hide a drop that was already measured, and a
    /// trace that lost events does not become trustworthy again.
    /// </summary>
    public void Clear()
    {
        lock (_sync)
        {
            ResetState();
            _journal.Clear();
        }
    }

    /// <summary>
    /// Everything a clear removes except the journal lines: the queued events, the proven
    /// names, the seen pids and the counters. The caller clears the journal itself, inside
    /// the same critical section as its own message queue, so a line cannot survive in one
    /// place only.
    /// </summary>
    public void ResetState()
    {
        lock (_sync)
        {
            while (_events.TryDequeue(out _))
            {
                // Lines of the cleared window cannot arrive from the queue afterwards.
            }

            _seenTargets.Clear();
            _dns?.Clear();

            // The status line starts from zero, like the Python clear; the next scan fills
            // the counters again from what is really there.
            Volatile.Write(ref _active, 0);
            Volatile.Write(ref _targetPids, Array.Empty<int>());
            Volatile.Write(ref _trackedPids, Array.Empty<int>());
            Volatile.Write(ref _names, new Dictionary<int, string>());
        }
    }

    private static bool Grew(TraceLostCounters next, TraceLostCounters previous)
    {
        return next.SessionEventsLost > previous.SessionEventsLost
            || next.SessionRealTimeBuffersLost > previous.SessionRealTimeBuffersLost
            || next.ConsumerEventsLost > previous.ConsumerEventsLost;
    }

    /// <summary>Any field going backwards means the read is older than what is already known.</summary>
    private static bool Decreased(TraceLostCounters next, TraceLostCounters previous)
    {
        return next.SessionEventsLost < previous.SessionEventsLost
            || next.SessionRealTimeBuffersLost < previous.SessionRealTimeBuffersLost
            || next.ConsumerEventsLost < previous.ConsumerEventsLost;
    }

    public void Dispose()
    {
        CancellationTokenSource? cancel;
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _running = false;
            cancel = _cancel;
            _cancel = null;
        }

        cancel?.Cancel();
        cancel?.Dispose();
    }

    private ProcessTrack CurrentTrack => Volatile.Read(ref _track);

    private string? NameFor(int pid, string? address)
    {
        if (string.IsNullOrEmpty(address))
        {
            return null;
        }

        var keys = Volatile.Read(ref _keys);
        if (!keys.TryGetValue(pid, out var key))
        {
            return null;
        }

        // No lock here: the journal calls this while it holds its own lock, and taking the
        // session lock as well would create a second lock order between the two classes.
        return Volatile.Read(ref _dns)?.NameFor(pid, address, key);
    }

    private async Task ScanProcessesAsync(SessionRequest request, CancellationToken token)
    {
        if (!_processGate.TryEnter())
        {
            // Another scan (the window's Find or List All) is in flight. The previous set
            // stays valid for this cycle; no second native scan starts behind the first.
            return;
        }

        try
        {
            await ScanProcessesCoreAsync(request, token).ConfigureAwait(false);
        }
        finally
        {
            _processGate.Exit();
        }
    }

    private async Task ScanProcessesCoreAsync(SessionRequest request, CancellationToken token)
    {
        IReadOnlyList<ProcessRow> rows;
        try
        {
            rows = await _processes.ReadAsync(token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            _diagnostics.ProcessScanFailed(exception.Message);
            _journal.AddError("process scan", exception.Message);

            // A failed scan proves nothing: the previous pids could have been reused by
            // another process, so no tracked set and no instance key is left behind.
            Volatile.Write(ref _keys, new Dictionary<int, ProcessKey>());
            Volatile.Write(ref _track, new ProcessTrack(new HashSet<int>(), new HashSet<int>()));
            Volatile.Write(ref _targetPids, Array.Empty<int>());
            Volatile.Write(ref _trackedPids, Array.Empty<int>());
            Volatile.Write(ref _names, new Dictionary<int, string>());
            return;
        }

        _diagnostics.ProcessScanSucceeded();
        var targets = ProcessFilter.FindByNeedle(request.Filter, rows);
        var tracked = ProcessFilter.BuildTrackedSet(targets, rows, request.IncludeChildren);
        var keys = new Dictionary<int, ProcessKey>();
        foreach (var row in rows)
        {
            if (tracked.Contains(row.Pid) && ProcessFilter.TryGetKey(row, out var key))
            {
                keys[row.Pid] = key;
            }
        }

        Volatile.Write(ref _keys, keys);
        Volatile.Write(ref _track, new ProcessTrack(targets, tracked));
        Volatile.Write(ref _targetPids, targets.OrderBy(pid => pid).ToArray());
        Volatile.Write(ref _trackedPids, tracked.OrderBy(pid => pid).ToArray());
        Volatile.Write(ref _names, ProcessFilter.NameMap(rows, tracked));
        lock (_sync)
        {
            _seenTargets.UnionWith(targets);
        }
    }

    private void DrainEvents(bool flushAll = false)
    {
        var remaining = flushAll ? int.MaxValue : EventsPerCycle;
        while (remaining-- > 0 && _events.TryDequeue(out var observation))
        {
            try
            {
                Handle(observation);
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                _diagnostics.QueueDropped();
                _journal.AddError("event handling", exception.Message);
            }
        }
    }

    private void Handle(EtwObservation observation)
    {
        ConnectEvidence? connects;
        DnsEvidence? dns;
        SessionRequest? request;
        lock (_sync)
        {
            connects = _connects;
            dns = _dns;
            request = _request;
        }

        if (connects == null || dns == null || request == null)
        {
            return;
        }

        ProcessKey? key = null;
        var keyPid = observation.Kind is EtwObservationKind.DnsQuery or EtwObservationKind.DnsResponse
            ? observation.HeaderProcessId
            : observation.OwnerProcessId ?? observation.HeaderProcessId;
        if (Volatile.Read(ref _keys).TryGetValue(keyPid, out var found))
        {
            key = found;
        }

        var track = CurrentTrack;
        var record = connects.Feed(observation);
        if (record != null)
        {
            _journal.AddConnectEvent(record, track, NameFor);
        }

        var query = dns.Feed(observation, key);
        if (query != null)
        {
            _journal.AddTarget(query, track);
        }
    }

    private async Task RunAsync(SessionRequest request, CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            var cycleStarted = _clock();
            try
            {
                await ScanProcessesAsync(request, token).ConfigureAwait(false);
                var tracked = CurrentTrack;
                DrainEvents();
                var snapshot = await _sockets.ReadAsync(request.IncludeUdp, token).ConfigureAwait(false);

                RecordSnapshot(snapshot, request.IncludeUdp);

                var result = _journal.ApplySnapshot(tracked, snapshot, NameFor);
                Interlocked.Exchange(ref _active, result.Active);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                break;
            }
            catch (SnapshotSourceException exception)
            {
                // The source throws only when every requested table failed, so the requested
                // tables are all counted as failed.
                _diagnostics.TcpSnapshotFailed(exception.Message);
                if (request.IncludeUdp)
                {
                    _diagnostics.UdpSnapshotFailed(exception.Message);
                }

                _journal.AddError("socket snapshot", exception.Message);
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                _diagnostics.TcpSnapshotFailed(exception.Message);
                _journal.AddError("session cycle", exception.Message);
            }

            Interlocked.Increment(ref _cycles);

            var elapsed = _clock() - cycleStarted;
            var delay = request.Interval - elapsed;
            if (delay > TimeSpan.Zero)
            {
                try
                {
                    await Task.Delay(delay, token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
        }
    }

    /// <summary>
    /// Counts a snapshot that came back for the diagnostics of the session. A snapshot can carry
    /// one readable table and one failed table; the failure is counted for that table only, and
    /// its rows from the other table stay usable.
    /// </summary>
    private void RecordSnapshot(SocketSnapshot snapshot, bool includeUdp)
    {
        if (snapshot.TcpFailed)
        {
            _diagnostics.TcpSnapshotFailed(snapshot.Error ?? "TCP table failed");
        }
        else
        {
            _diagnostics.TcpSnapshotSucceeded();
        }

        if (!includeUdp)
        {
            return;
        }

        if (snapshot.UdpFailed)
        {
            _diagnostics.UdpSnapshotFailed(snapshot.Error ?? "UDP table failed");
        }
        else
        {
            _diagnostics.UdpSnapshotSucceeded();
        }
    }
}
