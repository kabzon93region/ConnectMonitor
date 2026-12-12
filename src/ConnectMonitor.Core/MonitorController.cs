using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace ConnectMonitor.Core;

/// <summary>Result of a start request: what the window should show and whether a session runs.</summary>
public sealed record MonitorStartResult(bool Started, string Message);

/// <summary>One process scan for the window: rows, or why there are none.</summary>
public sealed record ProcessScanResult(bool Ok, string? Error, IReadOnlyList<ProcessRow> Rows);

/// <summary>
/// The window's non-visual half: it owns the journal, the session and the trace source,
/// keeps the lines in a queue for the UI thread, and never touches a control itself.
///
/// The window calls <see cref="StartAsync"/>, <see cref="StopAsync"/>, <see cref="Clear"/>
/// and <see cref="DrainMessages"/> from its own thread; the background poll only appends
/// lines to the journal, and the queue is written by the journal's own callback.
/// </summary>
public sealed class MonitorController : IDisposable
{
    private const int MaxDrainBatch = 2000;

    private readonly IProcessSnapshotSource _processes;
    private readonly ISocketSnapshotSource _sockets;
    private readonly Func<IEtwSource?>? _traceFactory;
    private readonly Func<DateTimeOffset> _clock;
    private readonly ConcurrentQueue<JournalEntry> _pending = new();
    private readonly PollGate _scanGate = new();
    private readonly Diagnostics _diagnostics = new();
    private readonly object _sync = new();

    private MonitorSession? _session;
    private IEtwSource? _trace;
    private Timer? _lossTimer;
    private string _filter = string.Empty;
    private DateTimeOffset? _startedAt;
    private IReadOnlyList<int> _seenPids = Array.Empty<int>();
    private IReadOnlyList<int> _lastTargets = Array.Empty<int>();
    private IReadOnlyDictionary<int, string> _lastNames = new Dictionary<int, string>();
    private int _lastActive;
    private int _lastTracked;
    private string _status = "Ready";
    private string? _eventsProblem;
    private bool _running;
    private bool _disposed;

    public MonitorController(
        IProcessSnapshotSource processes,
        ISocketSnapshotSource sockets,
        Func<IEtwSource?>? traceFactory = null,
        Func<DateTimeOffset>? clock = null,
        JournalOptions? journalOptions = null)
    {
        _processes = processes ?? throw new ArgumentNullException(nameof(processes));
        _sockets = sockets ?? throw new ArgumentNullException(nameof(sockets));
        _traceFactory = traceFactory;
        _clock = clock ?? (() => DateTimeOffset.Now);
        Journal = new Journal(options: journalOptions, clock: _clock);
        Journal.Appended += entry => _pending.Enqueue(entry);
    }

    public Journal Journal { get; }

    public Diagnostics Diagnostics => _diagnostics;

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

    public bool CanStart => !IsRunning;

    public bool CanStop => IsRunning;

    /// <summary>False when the trace source is absent or refused: the window says "sockets only".</summary>
    public bool EventsAvailable
    {
        get
        {
            lock (_sync)
            {
                return _eventsProblem == null && _trace != null;
            }
        }
    }

    /// <summary>Why connection events are missing, or null when they work.</summary>
    public string? EventsProblem
    {
        get
        {
            lock (_sync)
            {
                return _eventsProblem;
            }
        }
    }

    public string Status
    {
        get
        {
            lock (_sync)
            {
                return _status;
            }
        }
    }

    public string Filter
    {
        get
        {
            lock (_sync)
            {
                return _filter;
            }
        }
    }

    /// <summary>Target pids of the last scan, for the "PIDs:" label.</summary>
    public IReadOnlyList<int> TargetPids
    {
        get
        {
            lock (_sync)
            {
                return _session?.TargetPids ?? _lastTargets;
            }
        }
    }

    /// <summary>Names of the tracked pids of the last scan, for the "PIDs:" label.</summary>
    public IReadOnlyDictionary<int, string> ProcessNames
    {
        get
        {
            lock (_sync)
            {
                return _session?.ProcessNames ?? _lastNames;
            }
        }
    }

    public IReadOnlyList<int> SeenTargetPids
    {
        get
        {
            lock (_sync)
            {
                return _session?.SeenTargetPids ?? _seenPids;
            }
        }
    }

    /// <summary>Status bar text in the same shape as the Python version.</summary>
    public string StatisticsText
    {
        get
        {
            var session = CurrentSession();
            int targets;
            int active;
            int tracked;
            lock (_sync)
            {
                targets = session?.TargetPids.Count ?? _lastTargets.Count;
                active = session?.LastActive ?? _lastActive;
                tracked = session?.TrackedPids.Count ?? _lastTracked;
            }

            var statistics = Journal.Statistics(active, targets, tracked);
            var text = string.Format(
                CultureInfo.InvariantCulture,
                "Sockets: {0} | UDP: {1} | Active now: {2} | PIDs: {3} (target: {4})",
                statistics.SocketsSeen,
                statistics.UdpSeen,
                statistics.Active,
                statistics.TrackedPids,
                statistics.TargetPids);
            return statistics.Truncated ? text + " | limit reached" : text;
        }
    }

    /// <summary>Counters of the sources, the trace and this program's own queue.</summary>
    public DiagnosticsSnapshot DiagnosticsSnapshot => _diagnostics.Snapshot();

    /// <summary>Lines added since the last call, at most <paramref name="max"/> of them.</summary>
    public IReadOnlyList<JournalEntry> DrainMessages(int max = MaxDrainBatch)
    {
        var lines = new List<JournalEntry>();
        while (lines.Count < max && _pending.TryDequeue(out var entry))
        {
            lines.Add(entry);
        }

        return lines;
    }

    /// <summary>
    /// Copies every journal line and forgets the queued ones in one step, so the window can
    /// rebuild its text without duplicating a line or losing one to a concurrent tick.
    /// </summary>
    public IReadOnlyList<JournalEntry> TakeJournalSnapshot()
    {
        IReadOnlyList<JournalEntry> entries = Array.Empty<JournalEntry>();
        Journal.UseSnapshot(snapshot =>
        {
            while (_pending.TryDequeue(out _))
            {
                // The copy already contains every line that was queued.
            }

            entries = snapshot;
        });
        return entries;
    }

    /// <summary>
    /// One process scan for the window, sharing the session's single-flight gate: a scan
    /// that is already running is refused instead of starting a second native call, and a
    /// scan that takes too long reports a timeout instead of hanging the button.
    /// </summary>
    public async Task<ProcessScanResult> ScanProcessesAsync(TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        if (!_scanGate.TryEnter())
        {
            return new ProcessScanResult(false, "a process scan is already running", Array.Empty<ProcessRow>());
        }

        var keepGate = false;
        try
        {
            var read = _processes.ReadAsync(cancellationToken);
            var delay = Task.Delay(timeout, cancellationToken);
            var finished = await Task.WhenAny(read, delay).ConfigureAwait(false);
            if (!ReferenceEquals(finished, read))
            {
                // The native scan cannot be cancelled; the gate stays held until it ends,
                // so no second scan starts behind it.
                keepGate = true;
                _ = read.ContinueWith(_ => _scanGate.Exit(), CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                return new ProcessScanResult(
                    false,
                    string.Format(
                        CultureInfo.InvariantCulture,
                        "the process scan took longer than {0} s",
                        timeout.TotalSeconds.ToString("0.###", CultureInfo.InvariantCulture)),
                    Array.Empty<ProcessRow>());
            }

            return new ProcessScanResult(true, null, await read.ConfigureAwait(false));
        }
        catch (OperationCanceledException)
        {
            return new ProcessScanResult(false, "the process scan was cancelled", Array.Empty<ProcessRow>());
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            return new ProcessScanResult(false, exception.Message, Array.Empty<ProcessRow>());
        }
        finally
        {
            if (!keepGate)
            {
                _scanGate.Exit();
            }
        }
    }

    /// <summary>Starts one session; a second one is refused while the first runs.</summary>
    public async Task<MonitorStartResult> StartAsync(
        string? filter,
        TimeSpan interval,
        bool includeChildren,
        bool includeUdp,
        CancellationToken cancellationToken = default)
    {
        var text = (filter ?? string.Empty).Trim();
        if (text.Length == 0)
        {
            return Refuse("Enter part of the process name or path first.");
        }

        if (interval < SessionRequest.MinimumInterval || interval > SessionRequest.MaximumInterval)
        {
            return Refuse(string.Format(
                CultureInfo.InvariantCulture,
                "Every(s) must be between {0} and {1}.",
                SessionRequest.MinimumInterval.TotalSeconds.ToString("0.###", CultureInfo.InvariantCulture),
                SessionRequest.MaximumInterval.TotalSeconds.ToString("0.###", CultureInfo.InvariantCulture)));
        }

        if (IsRunning)
        {
            return Refuse("A session is already running.");
        }

        var scan = await ScanProcessesAsync(TimeSpan.FromSeconds(5), cancellationToken).ConfigureAwait(false);
        if (!scan.Ok)
        {
            return Refuse("Process scan failed: " + scan.Error);
        }

        var targets = ProcessFilter.FindByNeedle(text, scan.Rows);
        if (targets.Count == 0)
        {
            return Refuse("PIDs: not found");
        }

        Journal.UseSnapshot(_lines =>
        {
            while (_pending.TryDequeue(out _))
            {
                // Lines of the previous session must not appear in the new one.
            }
        });

        lock (_sync)
        {
            _eventsProblem = null;
        }

        var session = new MonitorSession(Journal, _diagnostics, _processes, _sockets, _clock, processGate: _scanGate);
        var start = session.Start(new SessionRequest(text, interval, includeChildren, includeUdp));
        if (!start.Started)
        {
            session.Dispose();
            return Refuse("A session is already running.");
        }

        lock (_sync)
        {
            _session = session;
            _running = true;
            _filter = text;
            _startedAt = _clock();
            _status = "Monitoring...";
        }

        var problem = AttachTrace(session);
        lock (_sync)
        {
            // A fault raised inside Start() already marked the source dead; keep that reason
            // instead of overwriting it with a "no problem" value.
            _eventsProblem = _eventsProblem ?? problem;
            _status = _eventsProblem == null ? "Monitoring..." : "Monitoring (sockets only)";
        }

        if (problem != null)
        {
            Journal.AddInfo("Connection events unavailable: " + problem + ". Journal shows sockets only.");
        }

        return new MonitorStartResult(true, Status);
    }

    public async Task<string> StopAsync(TimeSpan timeout)
    {
        MonitorSession? session;
        IEtwSource? trace;
        lock (_sync)
        {
            session = _session;
            trace = _trace;
            if (session == null)
            {
                _status = "Ready";
                return "No session is running.";
            }

            _status = "Stopping...";
        }

        // One budget for the whole stop: the trace source, the session and the adapter's
        // own shutdown share it, so the window never waits several timeouts in a row.
        var watch = Stopwatch.StartNew();
        var traceProblem = DetachTrace(trace, Remaining(timeout, watch));
        var stop = await session.StopAsync(Remaining(timeout, watch)).ConfigureAwait(false);
        if (!stop.Stopped)
        {
            // The trace is gone either way; keeping it would let the window claim that
            // connection events still work while the session is unfinished.
            var failure = traceProblem == null ? "Stop failed: " + stop.Error : "Stop failed: " + stop.Error + "; " + traceProblem;
            lock (_sync)
            {
                _status = failure;
                _trace = null;
                _eventsProblem = traceProblem ?? "the session did not stop";
            }

            Journal.AddInfo(failure);
            return failure;
        }

        var seen = session.SeenTargetPids;
        var lastActive = session.LastActive;
        var lastTargets = session.TargetPids;
        var lastTracked = session.TrackedPids.Count;
        var lastNames = session.ProcessNames;
        session.Dispose();
        var message = traceProblem == null ? "Stopped" : "Stopped; " + traceProblem;
        lock (_sync)
        {
            _seenPids = seen;
            _lastActive = lastActive;
            _lastTargets = lastTargets;
            _lastNames = lastNames;
            _lastTracked = lastTracked;
            _session = null;
            _trace = null;
            _running = false;
            _status = message;
            if (traceProblem != null)
            {
                _eventsProblem = traceProblem;
            }
        }

        if (traceProblem != null)
        {
            Journal.AddInfo("Connection events did not stop cleanly: " + traceProblem);
        }

        return message;
    }

    private static TimeSpan Remaining(TimeSpan budget, Stopwatch watch)
    {
        var left = budget - watch.Elapsed;
        return left > TimeSpan.Zero ? left : TimeSpan.Zero;
    }

    /// <summary>Clears the window: the lines, the repeat maps, the names and the unseen queue.</summary>
    public void Clear()
    {
        var session = CurrentSession();

        // Everything except the lines is reset first: queued events, proven names, seen pids.
        session?.ResetState();

        // The lines and the message queue are cleared inside one journal lock, so a line
        // added by the background poll at that moment either stays in both places or in
        // neither; the journal lock is reentrant, which is why Clear runs here.
        Journal.UseSnapshot(_lines =>
        {
            Journal.Clear();
            while (_pending.TryDequeue(out _))
            {
                // Lines queued for the cleared window must not appear afterwards.
            }
        });

        // The counters of the cleared window start from zero, so the status bar and the
        // export do not keep numbers of lines that are no longer shown.
        lock (_sync)
        {
            _lastActive = 0;
            _lastTargets = Array.Empty<int>();
            _lastNames = new Dictionary<int, string>();
            _lastTracked = 0;
            _seenPids = Array.Empty<int>();
        }
    }

    /// <summary>Writes the export of exactly the lines the window shows; returns the path.</summary>
    public string Export(string path)
    {
        if (string.IsNullOrEmpty(path))
        {
            throw new ArgumentException("the export path is empty", nameof(path));
        }

        var session = CurrentSession();
        var seen = SeenTargetPids;
        int active;
        int tracked;
        int targets;
        lock (_sync)
        {
            active = session?.LastActive ?? _lastActive;
            tracked = session?.TrackedPids.Count ?? _lastTracked;
            targets = session?.TargetPids.Count ?? _lastTargets.Count;
        }

        var statistics = Journal.Statistics(active, targets, tracked);
        var started = _startedAt?.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) ?? string.Empty;
        var context = new ExportContext(
            Filter,
            seen,
            started,
            _clock().ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture),
            statistics);
        return JournalExport.Write(Journal, context, path);
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
        }

        _lossTimer?.Dispose();
        _lossTimer = null;
        _trace?.Dispose();
        _trace = null;
        _session?.Dispose();
        _session = null;
    }

    private MonitorSession? CurrentSession()
    {
        lock (_sync)
        {
            return _session;
        }
    }

    private MonitorStartResult Refuse(string message)
    {
        lock (_sync)
        {
            _status = message;
        }

        return new MonitorStartResult(false, message);
    }

    private string? AttachTrace(MonitorSession session)
    {
        if (_traceFactory == null)
        {
            return "the event source is not attached in this mode";
        }

        IEtwSource? trace = null;
        try
        {
            trace = _traceFactory();
            if (trace == null)
            {
                return "no event source is available";
            }

            trace.Observation += observation => CurrentSession()?.TryEnqueue(observation);
            trace.Faulted += message =>
            {
                lock (_sync)
                {
                    _eventsProblem = "connection events stopped: " + message;
                    _status = "Monitoring (sockets only)";
                }

                Journal.AddInfo("Connection events stopped: " + message);
            };
            trace.Start();
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            trace?.Dispose();
            return exception.Message;
        }

        lock (_sync)
        {
            _trace = trace;
        }

        _lossTimer = new Timer(_ => PollLosses(), null, 1000, 1000);
        return null;
    }

    private string? DetachTrace(IEtwSource? trace, TimeSpan timeout)
    {
        _lossTimer?.Dispose();
        _lossTimer = null;
        if (trace == null)
        {
            return null;
        }

        string? problem = null;
        try
        {
            var code = trace.Stop(timeout);
            if (code != 0)
            {
                problem = "connection events did not stop cleanly (code " + code.ToString(CultureInfo.InvariantCulture) + ")";
            }
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            problem = "connection events did not stop cleanly: " + exception.Message;
        }
        finally
        {
            trace.Dispose();
        }

        return problem;
    }

    private void PollLosses()
    {
        IEtwSource? trace;
        MonitorSession? session;
        lock (_sync)
        {
            trace = _trace;
            session = _session;
        }

        if (trace == null || session == null)
        {
            return;
        }

        try
        {
            session.UpdateEventCounters(trace.ReadLostStatistics());
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            Journal.AddInfo("Connection event counters are not readable: " + exception.Message);
        }
    }
}
