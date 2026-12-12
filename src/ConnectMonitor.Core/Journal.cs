using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;

namespace ConnectMonitor.Core;

/// <summary>Kind of a journal line; the window colours lines by it.</summary>
public enum JournalKind
{
    Info,
    Tcp,
    Udp,
    New,
    Child,
    Warn,
    Target,
    Error,
}

/// <summary>
/// One journal line. <see cref="Text"/> is exactly what the window shows and what the
/// export repeats; the other fields keep the facts a reader may need without parsing text.
/// </summary>
public sealed record JournalEntry(
    JournalKind Kind,
    string Text,
    DateTimeOffset Timestamp,
    int? Pid = null,
    string? Address = null,
    int? Port = null,
    string? Name = null,
    string? State = null,
    string? Reason = null)
{
    /// <summary>Line with the user visible time stamp, as used by the export.</summary>
    public string ToDisplayLine()
    {
        return string.Concat("[", Timestamp.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture), "] ", Text);
    }
}

/// <summary>Counters shown in the status bar and in the export header.</summary>
public sealed record JournalStatistics(
    int SocketsSeen,
    int UdpSeen,
    int Active,
    int TargetPids,
    int TrackedPids,
    bool Truncated);

/// <summary>The target and tracked pid sets of one cycle; "child" means "not the target itself".</summary>
public sealed record ProcessTrack(IReadOnlySet<int> TargetPids, IReadOnlySet<int> TrackedPids)
{
    public bool IsChild(int pid)
    {
        return !TargetPids.Contains(pid);
    }

    public string PidLabel(int pid)
    {
        return IsChild(pid)
            ? string.Concat("PID=", pid.ToString(CultureInfo.InvariantCulture), " [child]")
            : "PID=" + pid.ToString(CultureInfo.InvariantCulture);
    }
}

/// <summary>Name proven for an address of a process, or null when nothing is proven.</summary>
public delegate string? NameLookup(int pid, string? address);

/// <summary>Settings and safety limits of the journal; the defaults match the Python version.</summary>
public sealed class JournalOptions
{
    public int MaxSockets { get; init; } = 20000;

    public int MaxEntries { get; init; } = 20000;

    public TimeSpan EventDedupe { get; init; } = TimeSpan.FromSeconds(5);

    public TimeSpan TargetDedupe { get; init; } = TimeSpan.FromSeconds(60);

    public int MaxDedupeKeys { get; init; } = 4000;

    /// <summary>Version shown in the export header.</summary>
    public string Version { get; init; } = string.Empty;
}

/// <summary>Everything the export header needs, so the text is built from one place.</summary>
public sealed record ExportContext(
    string ProcessFilter,
    IReadOnlyCollection<int> TargetPids,
    string SessionStarted,
    string ExportedAt,
    JournalStatistics Statistics);

/// <summary>
/// The journal of one session: it turns snapshots and normalized events into lines, keeps
/// the socket state it has already reported, suppresses repeats and builds the export.
///
/// The journal never invents a result: a UDP line has no peer and no state, a connect event
/// line exists only for a confirmed refusal or timeout, and a name appears only when the
/// lookup proved it. Sources report their failures through <see cref="AddError"/>, so an
/// error line is never mixed with an outcome line.
/// </summary>
public sealed class Journal
{
    private static readonly string[] Limitations =
    {
        "Line order: process -> peer it connects to (local socket) -> confirmed state.",
        "TARGET lines are DNS queries made by the selected process itself; the shared system cache is never read.",
        "TCP: IPv4, states ESTABLISHED and SYN_SENT, one snapshot per interval.",
        "UDP shows the local IPv4 endpoint of the process; Windows reports no peer and no state for it, so none is printed.",
        "The requested target (domain, URL, host from the application) is not in socket data; "
            + "the peer address is the confirmed socket target, not the requested domain.",
        "A refused or timed-out attempt is shown only when the connection event source reports it.",
        "connected means the TCP connection is established; login, the request and the server answer are not observed.",
    };

    private readonly JournalOptions _options;
    private readonly Func<DateTimeOffset> _clock;
    private readonly Func<double> _monotonic;
    private readonly object _sync = new();
    private readonly List<JournalEntry> _entries = new();
    private readonly Dictionary<string, string> _socketStates = new(StringComparer.Ordinal);
    private readonly HashSet<string> _udpSeen = new(StringComparer.Ordinal);
    private readonly Dictionary<string, double> _eventSeen = new(StringComparer.Ordinal);
    private readonly Dictionary<string, double> _targetSeen = new(StringComparer.Ordinal);
    private long _totalLines;
    private DateTimeOffset _sessionStarted;
    private bool _sessionStartedSet;
    private bool _truncated;

    public Journal(JournalOptions? options = null, Func<DateTimeOffset>? clock = null, Func<double>? monotonic = null)
    {
        _options = options ?? new JournalOptions();
        _clock = clock ?? (() => DateTimeOffset.Now);
        _monotonic = monotonic ?? (() => Environment.TickCount64 / 1000.0);
    }

    /// <summary>
    /// Raised for every added line, under the journal lock. A subscriber must return quickly
    /// and must not call back into the journal: the window only enqueues the line for its
    /// own thread, so the background poll never touches a control.
    /// </summary>
    public event Action<JournalEntry>? Appended;

    /// <summary>
    /// A copy of the lines, safe to read while the session writes: the background poll task
    /// appends to the journal, and a copy cannot be changed under a reader.
    /// </summary>
    public IReadOnlyList<JournalEntry> Entries
    {
        get
        {
            lock (_sync)
            {
                return _entries.ToArray();
            }
        }
    }

    /// <summary>
    /// Runs <paramref name="action"/> under the journal lock with a copy of every line, so
    /// a caller can copy the lines and forget the queued duplicates atomically: a line added
    /// meanwhile either is in the copy or arrives after it, never both.
    /// </summary>
    public void UseSnapshot(Action<IReadOnlyList<JournalEntry>> action)
    {
        if (action == null)
        {
            throw new ArgumentNullException(nameof(action));
        }

        lock (_sync)
        {
            action(_entries.ToArray());
        }
    }
    /// <summary>Lines added since the last clear, including lines dropped by the entry limit.</summary>
    public long TotalLines
    {
        get
        {
            lock (_sync)
            {
                return _totalLines;
            }
        }
    }

    /// <summary>True when a limit was reached; the journal says so once per limit.</summary>
    public bool Truncated
    {
        get
        {
            lock (_sync)
            {
                return _truncated;
            }
        }
    }

    /// <summary>Size of the refusal dedupe map; stays bounded on long sessions.</summary>
    public int EventDedupeKeys
    {
        get
        {
            lock (_sync)
            {
                return _eventSeen.Count;
            }
        }
    }

    /// <summary>Size of the target dedupe map; stays bounded on long sessions.</summary>
    public int TargetDedupeKeys
    {
        get
        {
            lock (_sync)
            {
                return _targetSeen.Count;
            }
        }
    }

    public JournalStatistics Statistics(int active, int targetPids, int trackedPids)
    {
        lock (_sync)
        {
            return new JournalStatistics(_socketStates.Count, _udpSeen.Count, active, targetPids, trackedPids, _truncated);
        }
    }

    /// <summary>
    /// Empties the lines and the repeat maps. The diagnostics of the session are a separate
    /// object and keep what they measured, so a clear cannot hide a drop that was counted.
    /// </summary>
    public void Clear()
    {
        lock (_sync)
        {
            _entries.Clear();
            _socketStates.Clear();
            _udpSeen.Clear();
            _eventSeen.Clear();
            _targetSeen.Clear();
            _totalLines = 0;
            _truncated = false;
        }
    }

    /// <summary>Session banner: what is watched and what the lines can show.</summary>
    public IReadOnlyList<JournalEntry> BeginSession(string filter, TimeSpan interval, bool includeChildren, bool includeUdp)
    {
        lock (_sync)
        {
            _sessionStarted = _clock();
            _sessionStartedSet = true;
            return new[]
            {
                AddInfo(string.Format(
                    CultureInfo.InvariantCulture,
                    "Session start: filter='{0}', every {1}s, child procs={2}, UDP endpoints={3}",
                    filter,
                    FormatInterval(interval),
                    includeChildren ? "yes" : "no",
                    includeUdp ? "yes" : "no")),
                AddInfo("TCP states are confirmed; UDP lines show the local endpoint only - Windows reports no peer or state for it."),
            };
        }
    }

    public JournalEntry AddInfo(string text)
    {
        lock (_sync)
        {
            return Append(JournalKind.Info, text);
        }
    }

    /// <summary>Source failure: a separate line, never mixed with a connection outcome.</summary>
    public JournalEntry AddError(string stage, string message)
    {
        lock (_sync)
        {
            return Append(JournalKind.Error, "ERROR: " + stage + ": " + message);
        }
    }

    /// <summary>
    /// Turns one socket snapshot into lines. Returns the lines added and the number of
    /// reportable sockets of this cycle, which is the "active" counter.
    /// </summary>
    public SnapshotResult ApplySnapshot(ProcessTrack track, SocketSnapshot snapshot, NameLookup? names)
    {
        if (track == null)
        {
            throw new ArgumentNullException(nameof(track));
        }

        if (snapshot == null)
        {
            throw new ArgumentNullException(nameof(snapshot));
        }

        var added = new List<JournalEntry>();
        lock (_sync)
        {
            if (snapshot.Error != null)
            {
                added.Add(AddError("socket snapshot", snapshot.Error));
            }

            var active = ApplyConnections(track, snapshot, names, added);
            ApplyUdp(track, snapshot.Udp, added);
            return new SnapshotResult(added, active);
        }
    }

    private int ApplyConnections(ProcessTrack track, SocketSnapshot snapshot, NameLookup? names, List<JournalEntry> added)
    {
        var active = 0;
        foreach (var connection in snapshot.Tcp)
        {
            if (!connection.IsReportable || !track.TrackedPids.Contains(connection.Pid))
            {
                continue;
            }

            active++;
            var label = connection.StateText;
            var key = TcpKey(connection);
            string? previous = null;
            if (_socketStates.TryGetValue(key, out var known))
            {
                if (string.Equals(known, label, StringComparison.Ordinal))
                {
                    continue;
                }

                previous = known;
            }
            else if (_socketStates.Count >= _options.MaxSockets)
            {
                NoteLimit("Socket limit reached (" + _options.MaxSockets + "); further sockets are not counted.");
                continue;
            }

            _socketStates[key] = label;
            var address = connection.RemoteAddress.ToString();
            var name = names?.Invoke(connection.Pid, address);
            var text = BuildTcpLine(track, connection, name, previous);
            var entry = Append(
                previous == null ? (track.IsChild(connection.Pid) ? JournalKind.Child : JournalKind.New) : JournalKind.Tcp,
                text,
                connection.Pid,
                address,
                connection.RemotePort,
                name,
                label);
            added.Add(entry);
        }

        return active;
    }

    /// <summary>
    /// A connect event line: only a confirmed refusal or timeout is shown, and only when the
    /// event carried the address. "connected" is already visible as an established socket.
    /// </summary>
    public JournalEntry? AddConnectEvent(ConnectRecord record, ProcessTrack track, NameLookup? names)
    {
        if (record == null || track == null)
        {
            throw new ArgumentNullException(record == null ? nameof(record) : nameof(track));
        }

        lock (_sync)
        {
            return AddConnectEventCore(record, track, names);
        }
    }

    private JournalEntry? AddConnectEventCore(ConnectRecord record, ProcessTrack track, NameLookup? names)
    {
        if (!_sessionStartedSet || record.Timestamp < _sessionStarted)
        {
            return null;
        }

        if (!record.IsFailure || record.Address == null || !track.TrackedPids.Contains(record.Pid))
        {
            return null;
        }

        var result = ConnectOutcomeMap.Label(record.Outcome);
        if (result == null)
        {
            return null;
        }

        var key = string.Format(
            CultureInfo.InvariantCulture,
            "EVENT|{0}|{1}|{2}|{3}",
            record.Pid,
            record.Address,
            record.Port?.ToString(CultureInfo.InvariantCulture) ?? "?",
            result);
        if (!AllowEvent(_eventSeen, key, _options.EventDedupe))
        {
            return null;
        }

        var name = names?.Invoke(record.Pid, record.Address);
        var nameSuffix = name == null ? string.Empty : " (" + name + ")";
        var target = string.Concat(record.Address, ":", record.Port?.ToString(CultureInfo.InvariantCulture) ?? "?", nameSuffix);
        var text = string.Format(
            CultureInfo.InvariantCulture,
            "TCP  {0}  -> {1}  {2}  (connect event, no local socket seen)",
            track.PidLabel(record.Pid),
            target,
            result);
        return Append(JournalKind.Warn, text, record.Pid, record.Address, record.Port, name, result);
    }

    /// <summary>A DNS query made by a tracked process. A query is a target line, never a connection.</summary>
    public JournalEntry? AddTarget(DnsQueryRecord query, ProcessTrack track)
    {
        if (query == null || track == null)
        {
            throw new ArgumentNullException(query == null ? nameof(query) : nameof(track));
        }

        lock (_sync)
        {
            return AddTargetCore(query, track);
        }
    }

    private JournalEntry? AddTargetCore(DnsQueryRecord query, ProcessTrack track)
    {
        if (!_sessionStartedSet || query.Timestamp < _sessionStarted)
        {
            return null;
        }

        if (!track.TrackedPids.Contains(query.Pid))
        {
            return null;
        }

        var key = string.Format(CultureInfo.InvariantCulture, "TARGET|{0}|{1}", query.Pid, query.Name);
        if (!AllowEvent(_targetSeen, key, _options.TargetDedupe))
        {
            return null;
        }

        var text = string.Format(
            CultureInfo.InvariantCulture,
            "TARGET  {0}  {1}  (DNS query made by this process)",
            track.PidLabel(query.Pid),
            query.Name);
        return Append(JournalKind.Target, text, query.Pid, null, null, query.Name, null);
    }

    /// <summary>Export text built from exactly the lines the window shows.</summary>
    public string BuildExport(ExportContext context)
    {
        if (context == null)
        {
            throw new ArgumentNullException(nameof(context));
        }

        JournalEntry[] entries;
        lock (_sync)
        {
            entries = _entries.ToArray();
        }

        var lines = new List<string>
        {
            HeaderTitle(),
            "Process filter: " + (string.IsNullOrEmpty(context.ProcessFilter) ? "-" : context.ProcessFilter),
            "Target PIDs seen: " + (context.TargetPids.Count == 0
                ? "-"
                : string.Join(", ", context.TargetPids.OrderBy(pid => pid).Select(pid => pid.ToString(CultureInfo.InvariantCulture)))),
            "Session started: " + (string.IsNullOrEmpty(context.SessionStarted) ? "-" : context.SessionStarted),
            "Exported: " + (string.IsNullOrEmpty(context.ExportedAt) ? "-" : context.ExportedAt),
            string.Format(
                CultureInfo.InvariantCulture,
                "Sockets seen: {0} | Active at export: {1}",
                context.Statistics.SocketsSeen,
                context.Statistics.Active),
            string.Empty,
            "What this data can and cannot show:",
        };

        foreach (var limitation in Limitations)
        {
            lines.Add("  " + limitation);
        }

        lines.Add(string.Empty);
        lines.Add(string.Format(CultureInfo.InvariantCulture, "Journal ({0} lines):", entries.Length));
        foreach (var entry in entries)
        {
            lines.Add(entry.ToDisplayLine());
        }

        return string.Join("\n", lines) + "\n";
    }

    /// <summary>
    /// The first line of the export. The version comes from the caller, because the product version
    /// is set once in the application project; a journal without one prints no version at all
    /// instead of a stale number.
    /// </summary>
    private string HeaderTitle()
    {
        var title = "Connection Monitor";
        if (!string.IsNullOrWhiteSpace(_options.Version))
        {
            title += " v" + _options.Version;
        }

        return title + " - session export";
    }

    private void ApplyUdp(ProcessTrack track, IReadOnlyList<UdpEndpoint> endpoints, List<JournalEntry> added)
    {
        var current = new HashSet<string>(StringComparer.Ordinal);
        foreach (var endpoint in endpoints)
        {
            if (!track.TrackedPids.Contains(endpoint.Pid) || endpoint.LocalPort <= 0)
            {
                continue;
            }

            var address = endpoint.LocalAddress.ToString();
            var key = string.Format(
                CultureInfo.InvariantCulture,
                "UDP|{0}|{1}:{2}",
                endpoint.Pid,
                address,
                endpoint.LocalPort);
            current.Add(key);
            if (_udpSeen.Contains(key))
            {
                continue;
            }

            if (_udpSeen.Count >= _options.MaxSockets)
            {
                NoteLimit("Socket limit reached (" + _options.MaxSockets + "); further endpoints are not counted.");
                continue;
            }

            _udpSeen.Add(key);
            var text = string.Format(
                CultureInfo.InvariantCulture,
                "UDP  {0}  {1}:{2}  (local endpoint, peer not reported)",
                track.PidLabel(endpoint.Pid),
                address,
                endpoint.LocalPort);
            added.Add(Append(
                track.IsChild(endpoint.Pid) ? JournalKind.Child : JournalKind.Udp,
                text,
                endpoint.Pid,
                address,
                endpoint.LocalPort,
                null,
                null));
        }

        // An endpoint that disappeared from the snapshot is reported again when it returns.
        _udpSeen.IntersectWith(current);
    }

    private static string BuildTcpLine(ProcessTrack track, TcpConnection connection, string? name, string? previous)
    {
        var nameSuffix = name == null ? string.Empty : " (" + name + ")";
        var suffix = previous == null ? string.Empty : "  (was " + previous + ")";
        return string.Format(
            CultureInfo.InvariantCulture,
            "TCP  {0}  -> {1}:{2}{3}  (local {4})  {5}{6}",
            track.PidLabel(connection.Pid),
            connection.RemoteAddress,
            connection.RemotePort,
            nameSuffix,
            connection.LocalAddress + ":" + connection.LocalPort.ToString(CultureInfo.InvariantCulture),
            connection.StateText,
            suffix);
    }

    private static string TcpKey(TcpConnection connection)
    {
        return string.Format(
            CultureInfo.InvariantCulture,
            "TCP|{0}|{1}:{2}|{3}:{4}",
            connection.Pid,
            connection.LocalAddress,
            connection.LocalPort,
            connection.RemoteAddress,
            connection.RemotePort);
    }

    private static string FormatInterval(TimeSpan interval)
    {
        // "%g" of the Python banner: 1, 0.5, 2.5 - no trailing zeros.
        return interval.TotalSeconds.ToString("0.###", CultureInfo.InvariantCulture);
    }

    private bool AllowEvent(Dictionary<string, double> store, string key, TimeSpan window)
    {
        var now = _monotonic();
        if (store.TryGetValue(key, out var last) && now - last < window.TotalSeconds)
        {
            return false;
        }

        PruneDedupe(store, window);
        store[key] = now;
        return true;
    }

    private void PruneDedupe(Dictionary<string, double> store, TimeSpan window)
    {
        if (store.Count < _options.MaxDedupeKeys)
        {
            return;
        }

        var now = _monotonic();
        var windowSeconds = window.TotalSeconds * 2;
        foreach (var key in store.Where(item => now - item.Value > windowSeconds).Select(item => item.Key).ToList())
        {
            store.Remove(key);
        }

        if (store.Count >= _options.MaxDedupeKeys)
        {
            var overflow = store.Count - _options.MaxDedupeKeys + 1;
            foreach (var key in store.OrderBy(item => item.Value).Take(overflow).Select(item => item.Key).ToList())
            {
                store.Remove(key);
            }
        }
    }

    private void NoteLimit(string text)
    {
        if (_truncated)
        {
            return;
        }

        _truncated = true;
        AddInfo(text);
    }

    private JournalEntry Append(
        JournalKind kind,
        string text,
        int? pid = null,
        string? address = null,
        int? port = null,
        string? name = null,
        string? state = null,
        string? reason = null)
    {
        var entry = new JournalEntry(kind, text, _clock(), pid, address, port, name, state, reason);
        _totalLines++;
        if (_entries.Count >= _options.MaxEntries)
        {
            _entries.RemoveAt(0);
        }

        _entries.Add(entry);
        Appended?.Invoke(entry);
        return entry;
    }
}

/// <summary>Lines added by one snapshot and the number of reportable sockets of that cycle.</summary>
public sealed record SnapshotResult(IReadOnlyList<JournalEntry> Added, int Active);
