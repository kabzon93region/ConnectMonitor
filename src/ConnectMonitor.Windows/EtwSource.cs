using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Threading;
using ConnectMonitor.Core;

namespace ConnectMonitor.Windows;

/// <summary>
/// Live decoding of Winsock-AFD and DNS-Client events through ETW.
///
/// The session is real time, carries a unique name and never restarts an existing
/// session: if the name is already in use the start fails instead of attaching to
/// somebody else's trace. Field names come from the provider manifests:
///   * 1000 AfdCreate          -> ProcessId (owner), Endpoint, AddressFamily
///   * 1001 AfdClose           -> Endpoint
///   * 1002 AfdCleanup         -> Endpoint
///   * 1017/1020 AfdConnect*   -> Endpoint, Status
///   * 1018/1021 AfdConnect*   -> Endpoint, Status, AddressLen, Address
///   * DNS 3001/3006 queries   -> QueryName, QueryType
///   * DNS 3008/3013/3018/3020 -> QueryName, QueryStatus, QueryResults
///
/// Events are converted to <see cref="EtwObservation"/> inside the trace callback:
/// every string and byte array is copied, because the native record is only valid
/// while the callback runs.
/// </summary>
public sealed class EtwSession : IDisposable
{
    public const string AfdProviderGuid = "e53c6823-7bb8-44bb-90dc-3f86090d48a6";
    public const string DnsClientProviderGuid = "1c95126e-7eea-49a9-a3fe-a378b03ddb4d";

    private static readonly Guid AfdProviderId = Guid.Parse(AfdProviderGuid);
    private static readonly Guid DnsProviderId = Guid.Parse(DnsClientProviderGuid);

    private const int TextBufferSize = 4096;
    private const int ErrorTimeout = 1460;
    private const int TraceBufferSizeKb = 128;
    private const int TraceMinimumBuffersFloor = 32;
    private const int TraceMaximumBuffersFloor = 128;
    private const int NameBufferChars = 512;

    private readonly EtwProviderSubscription[] _providers;
    private readonly TdhPropertyReader _reader = new();
    private readonly object _sync = new();
    private IntPtr _propertiesBuffer;
    private IntPtr _nameBuffer;
    private IntPtr _logfileBuffer;
    private EventRecordCallback? _callback;
    private Thread? _traceThread;
    private ulong _sessionHandle;
    private ulong _traceHandle;
    private long _recordsSeen;
    private long _recordsRelevant;
    private int _started;
    private int _stopping;
    private long _qpcFrequency;
    private long _qpcStart;
    private DateTimeOffset _wallStart;
    private int _consumerEventsLost;

    public EtwSession(string sessionName, IEnumerable<EtwProviderSubscription> providers)
    {
        if (string.IsNullOrWhiteSpace(sessionName))
        {
            throw new ArgumentException("session name is required", nameof(sessionName));
        }

        SessionName = sessionName;
        _providers = new List<EtwProviderSubscription>(providers).ToArray();
        if (_providers.Length == 0)
        {
            throw new ArgumentException("at least one provider is required", nameof(providers));
        }
    }

    /// <summary>Raised on the trace thread for every observation of a subscribed provider.</summary>
    public event Action<EtwObservation>? Observation;

    /// <summary>Raised once when the trace thread stops after a successful start.</summary>
    public event Action<EtwSourceException>? Faulted;

    public string SessionName { get; }

    /// <summary>Sessions of earlier runs that <see cref="Start"/> stopped before starting.</summary>
    public int RemovedStaleSessions { get; private set; }

    /// <summary>Code of the last session enumeration; 122 means "array too small, count is valid".</summary>
    public static int LastEnumerateCode { get; private set; }

    /// <summary>Number of running sessions reported by the last enumeration.</summary>
    public static int LastEnumerateCount { get; private set; }

    /// <summary>True when the last enumeration read every running session, not just some of them.</summary>
    public static bool LastEnumerateComplete { get; private set; }

    public bool IsRunning => Volatile.Read(ref _started) == 1 && Volatile.Read(ref _stopping) == 0;

    public long RecordsSeen => Interlocked.Read(ref _recordsSeen);

    public long RecordsRelevant => Interlocked.Read(ref _recordsRelevant);

    /// <summary>Unique session name: a stale session of a previous run never collides with this one.</summary>
    public static string CreateUniqueName(string prefix)
    {
        return string.Format(
            System.Globalization.CultureInfo.InvariantCulture,
            "{0}-{1}-{2}",
            prefix,
            Environment.ProcessId,
            DateTime.UtcNow.Ticks);
    }

    /// <summary>
    /// Sizes of the native structures the session marshals. A mismatch means the process
    /// layout is not the supported x64 one, and the trace data cannot be trusted.
    /// </summary>
    public static string[] CheckLayout()
    {
        var expected = new (Type Type, int Size)[]
        {
            (typeof(WnodeHeader), 48),
            (typeof(EventTraceProperties), 120),
            (typeof(EventTraceHeader), 48),
            (typeof(EventTrace), 88),
            (typeof(TimeZoneInformation), 172),
            (typeof(TraceLogfileHeader), 280),
            (typeof(EventTraceLogfile), 448),
            (typeof(EventRecordHeader), 120),
        };
        var problems = new List<string>();
        foreach (var (type, size) in expected)
        {
            var actual = Marshal.SizeOf(type);
            if (actual != size)
            {
                problems.Add(string.Format(
                    System.Globalization.CultureInfo.InvariantCulture,
                    "{0}: {1} != {2}",
                    type.Name,
                    actual,
                    size));
            }
        }

        return problems.ToArray();
    }

    /// <summary>True when a session with this name exists; needs no privileges.</summary>
    public static bool SessionExists(string sessionName)
    {
        var buffer = CreatePropertiesBuffer(sessionName, out _, out _);
        try
        {
            return EtwNative.ControlTraceW(0, sessionName, buffer, EtwNative.EventTraceControlQuery) == EtwNative.ErrorSuccess;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    /// <summary>
    /// The part of a name made by <see cref="CreateUniqueName"/> before the owner pid.
    /// </summary>
    public static string SessionPrefixOf(string sessionName)
    {
        if (sessionName == null)
        {
            return string.Empty;
        }

        var parts = sessionName.Split('-');
        return parts.Length < 3 ? string.Empty : string.Join("-", parts, 0, parts.Length - 2);
    }

    /// <summary>The pid written into a name made by <see cref="CreateUniqueName"/>, or 0.</summary>
    public static int OwnerPidOf(string sessionName)
    {
        if (sessionName == null)
        {
            return 0;
        }

        var parts = sessionName.Split('-');
        if (parts.Length < 3
            || !int.TryParse(parts[^2], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var pid)
            || pid <= 0)
        {
            return 0;
        }

        return pid;
    }

    /// <summary>
    /// The moment written into a name made by <see cref="CreateUniqueName"/>; false when the last
    /// part is not a UTC tick count, so a name that merely looks like ours is not treated as ours.
    /// </summary>
    public static bool TrySessionCreatedAt(string sessionName, out DateTimeOffset createdUtc)
    {
        createdUtc = default;
        if (sessionName == null)
        {
            return false;
        }

        var parts = sessionName.Split('-');
        if (parts.Length < 3
            || !long.TryParse(parts[^1], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var ticks)
            || ticks <= 0
            || ticks > DateTimeOffset.MaxValue.Ticks)
        {
            return false;
        }

        createdUtc = new DateTimeOffset(ticks, TimeSpan.Zero);
        return true;
    }

    /// <summary>
    /// True when the session name belongs to this session's family: same prefix and a moment that
    /// was written by <see cref="CreateUniqueName"/>. A name that merely looks similar is not ours.
    /// </summary>
    public bool Owns(string sessionName)
    {
        var prefix = SessionPrefixOf(SessionName);
        return prefix.Length > 0
            && !string.Equals(sessionName, SessionName, StringComparison.Ordinal)
            && string.Equals(SessionPrefixOf(sessionName), prefix, StringComparison.Ordinal)
            && TrySessionCreatedAt(sessionName, out _);
    }

    /// <summary>
    /// True when nobody consumes this session any more: its owner process is gone, or the pid in
    /// its name now belongs to a process that started after the session was created.
    /// </summary>
    public bool IsStale(string sessionName)
    {
        if (!Owns(sessionName) || !TrySessionCreatedAt(sessionName, out var createdAt))
        {
            return false;
        }
        var owner = OwnerPidOf(sessionName);
        if (owner == 0)
        {
            return false;
        }

        var started = OwnerStartedAt(owner);
        if (started == null)
        {
            // The owner cannot be inspected (or is gone): only a missing process makes it stale.
            return !IsOwnerProcessAlive(owner);
        }

        return started.Value > createdAt;
    }

    /// <summary>Start time of the process, or null when it is gone or cannot be inspected.</summary>
    private static DateTimeOffset? OwnerStartedAt(int pid)
    {
        try
        {
            using var process = System.Diagnostics.Process.GetProcessById(pid);
            return new DateTimeOffset(process.StartTime.ToUniversalTime(), TimeSpan.Zero);
        }
        catch (Exception exception) when (exception is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return null;
        }
    }


    /// <summary>
    /// Stops the sessions of earlier runs that nobody consumes. A killed window leaves its
    /// session running: it keeps collecting every event of the shared providers, its own buffer
    /// pool fills up, and the system then drops the events of the newer sessions as well, so the
    /// live window shows nothing but losses. Only names with the prefix of this session and a
    /// dead owner pid are stopped; the session of a running copy is left alone.
    /// </summary>
    public int RemoveStaleSessions()
    {
        var removed = 0;
        foreach (var name in RunningSessions())
        {
            if (!IsStale(name))
            {
                continue;
            }

            var buffer = CreatePropertiesBuffer(name, out _, out _);
            try
            {
                if (EtwNative.ControlTraceW(0, name, buffer, EtwNative.EventTraceControlStop) == EtwNative.ErrorSuccess)
                {
                    removed++;
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }

        RemovedStaleSessions = removed;
        return removed;
    }

    /// <summary>
    /// True when a "no sessions" answer of the controller means that no session is running, and
    /// not that the caller was refused: a refusal has to be reported as an error, never as an
    /// empty list.
    /// </summary>
    public static bool IsEmptyAnswerFinal(int code)
    {
        return code == EtwNative.ErrorSuccess
            || code == EtwNative.ErrorInsufficientBuffer
            || code == EtwNative.ErrorMoreData;
    }

    /// <summary>Names of the running sessions; an unprivileged caller gets an empty list.</summary>
    public static List<string> RunningSessions()
    {
        var names = new List<string>();
        LastEnumerateComplete = false;
        for (var attempt = 0; attempt < 3; attempt++)
        {
            var probe = EtwNative.QueryAllTracesW(IntPtr.Zero, 0, out var count);
            LastEnumerateCode = probe;
            LastEnumerateCount = count;
            if (count <= 0)
            {
                // No session is running. Nothing to read is a complete answer, but only when the
                // trace controller accepted the query; an access denial is not "no sessions".
                LastEnumerateComplete = IsEmptyAnswerFinal(probe);
                return names;
            }

            if (probe != EtwNative.ErrorInsufficientBuffer && probe != EtwNative.ErrorMoreData)
            {
                return names;
            }

            // A session can appear between the count and the fill: one spare block each time.
            names.Clear();
            var code = ReadSessions(count + 1, names);
            if (code == EtwNative.ErrorSuccess)
            {
                LastEnumerateComplete = true;
                return names;
            }

            if (code != EtwNative.ErrorMoreData)
            {
                return names;
            }
        }

        return names;
    }

    /// <summary>Fills one properties block per running session and reads the session names back.</summary>
    private static int ReadSessions(int count, List<string> names)
    {
        var size = Marshal.SizeOf<EventTraceProperties>();
        var entrySize = size + (NameBufferChars * 2);
        var array = Marshal.AllocHGlobal(count * IntPtr.Size);
        var blocks = new IntPtr[count];
        try
        {
            for (var index = 0; index < count; index++)
            {
                var block = Marshal.AllocHGlobal(entrySize);
                blocks[index] = block;
                for (var offset = 0; offset < entrySize; offset++)
                {
                    Marshal.WriteByte(block, offset, 0);
                }

                var properties = new EventTraceProperties
                {
                    Wnode = new WnodeHeader { BufferSize = (uint)entrySize },
                    LoggerNameOffset = (uint)size,
                };
                Marshal.StructureToPtr(properties, block, false);
                Marshal.WriteIntPtr(array, index * IntPtr.Size, block);
            }

            var code = EtwNative.QueryAllTracesW(array, count, out var filled);
            if (code != EtwNative.ErrorSuccess)
            {
                return code;
            }

            for (var index = 0; index < filled && index < count; index++)
            {
                var properties = Marshal.PtrToStructure<EventTraceProperties>(blocks[index]);
                var offset = (int)properties.LoggerNameOffset;
                if (offset <= 0 || offset >= entrySize)
                {
                    continue;
                }

                var name = Marshal.PtrToStringUni(blocks[index] + offset);
                if (!string.IsNullOrEmpty(name))
                {
                    names.Add(name!);
                }
            }

            return code;
        }
        finally
        {
            foreach (var block in blocks)
            {
                if (block != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(block);
                }
            }

            Marshal.FreeHGlobal(array);
        }
    }

    public static bool IsOwnerProcessAlive(int pid)
    {
        try
        {
            using var process = System.Diagnostics.Process.GetProcessById(pid);
            return !process.HasExited;
        }
        catch (ArgumentException)
        {
            return false;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            // A process we may not inspect is treated as alive: its session is left alone.
            return true;
        }
    }

    /// <summary>Starts the session and the trace thread. Throws <see cref="EtwSourceException"/> with the Win32 code.</summary>
    public void Start()
    {
        lock (_sync)
        {
            if (Volatile.Read(ref _started) == 1)
            {
                throw new InvalidOperationException("session is already started");
            }

            if (SessionExists(SessionName))
            {
                throw new EtwSourceException(
                    "an ETW session with the name '" + SessionName + "' already exists; it is not restarted",
                    EtwNative.ErrorAlreadyExists);
            }

            // A session left behind by a killed window starves the shared real-time pool, so the
            // new session loses every event. Best effort: without the trace privilege nothing is
            // removed here and the start below reports the real error.
            _ = RemoveStaleSessions();

            _propertiesBuffer = CreatePropertiesBuffer(SessionName, out _nameBuffer, out _);
            var code = EtwNative.StartTraceW(out _sessionHandle, SessionName, _propertiesBuffer);
            if (code != EtwNative.ErrorSuccess)
            {
                FreeBuffers();
                throw new EtwSourceException("StartTrace failed with code " + code, code);
            }

            try
            {
                foreach (var provider in _providers)
                {
                    var enable = EtwNative.EnableTraceEx2(
                        _sessionHandle,
                        provider.ProviderId,
                        EtwNative.EventControlCodeEnableProvider,
                        provider.Level,
                        provider.MatchAnyKeyword,
                        0,
                        0,
                        IntPtr.Zero);
                    if (enable != EtwNative.ErrorSuccess)
                    {
                        throw new EtwSourceException(
                            "EnableTraceEx2 failed for " + provider.ProviderId + " with code " + enable,
                            enable);
                    }
                }

                OpenTrace();
            }
            catch
            {
                _ = StopSession();
                FreeBuffers();
                throw;
            }

            _traceThread = new Thread(TraceLoop)
            {
                IsBackground = true,
                Name = "etw-process-trace",
            };
            Volatile.Write(ref _started, 1);
            _traceThread.Start();
        }
    }

    /// <summary>
    /// Stops the trace and the session and waits for the trace thread up to the timeout.
    /// Returns 0 on a clean stop, otherwise the first Win32/ETW code that failed: the
    /// caller reports a failed stop instead of pretending the session is gone.
    /// </summary>
    public int Stop(TimeSpan timeout)
    {
        var stopCode = 0;
        Thread? thread;
        lock (_sync)
        {
            if (Volatile.Read(ref _started) != 1)
            {
                return 0;
            }

            Volatile.Write(ref _stopping, 1);
            if (_traceHandle != 0)
            {
                var closeCode = EtwNative.CloseTrace(_traceHandle);
                // A pending close is the accepted result: the consumer ends when CloseTrace
                // asked it to, and the session itself is stopped below.
                if (closeCode != EtwNative.ErrorSuccess && closeCode != EtwNative.ErrorCtxClosePending)
                {
                    stopCode = closeCode;
                }

                _traceHandle = 0;
            }

            thread = _traceThread;
        }

        if (thread != null && thread != Thread.CurrentThread)
        {
            thread.Join(timeout);
        }

        var threadStopped = thread == null || !thread.IsAlive;
        lock (_sync)
        {
            if (!threadStopped)
            {
                // The consumer still owns the native record buffer: freeing anything here
                // would hand it to a callback. The thread reference is kept, the session stays
                // marked as running, and every later stop keeps reporting the timeout until
                // the consumer really ends.
                return stopCode != 0 ? stopCode : ErrorTimeout;
            }

            _traceThread = null;

            if (_logfileBuffer != IntPtr.Zero)
            {
                var logfile = Marshal.PtrToStructure<EventTraceLogfile>(_logfileBuffer);
                _consumerEventsLost = (int)logfile.EventsLost;
            }

            var sessionCode = StopSession();
            if (stopCode == 0 && sessionCode != 0)
            {
                stopCode = sessionCode;
            }

            FreeBuffers();
            Volatile.Write(ref _started, 0);
            Volatile.Write(ref _stopping, 0);
            Observation = null;
            Faulted = null;
            _reader.Dispose();
        }

        return stopCode;
    }

    public void Dispose()
    {
        // No extra wait here: the caller's stop budget already ran out, or is still running.
        // A trace thread that is still alive keeps its buffers; the process is going away.
        var stopCode = Stop(TimeSpan.Zero);
        if (stopCode != ErrorTimeout)
        {
            // A trace thread that did not stop may still read through the property reader.
            _reader.Dispose();
        }
    }

    /// <summary>
    /// Lost counters: what the session itself dropped and what the consumer dropped.
    /// A counter that cannot be read is reported as unavailable, never as zero.
    /// </summary>
    public TraceLostCounters? ReadLostStatistics()
    {
        if (string.IsNullOrEmpty(SessionName))
        {
            return null;
        }

        var buffer = CreatePropertiesBuffer(SessionName, out _, out _);
        try
        {
            var code = EtwNative.ControlTraceW(0, SessionName, buffer, EtwNative.EventTraceControlQuery);
            if (code != EtwNative.ErrorSuccess)
            {
                return null;
            }

            var properties = Marshal.PtrToStructure<EventTraceProperties>(buffer);
            return new TraceLostCounters(properties.EventsLost, properties.RealTimeBuffersLost, (ulong)Volatile.Read(ref _consumerEventsLost));
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static IntPtr CreatePropertiesBuffer(string sessionName, out IntPtr namePointer, out int nameOffset)
    {
        var size = Marshal.SizeOf<EventTraceProperties>();
        nameOffset = size;
        var nameBytes = (sessionName.Length + 1) * 2;
        var buffer = Marshal.AllocHGlobal(size + nameBytes);
        for (var index = 0; index < size + nameBytes; index++)
        {
            Marshal.WriteByte(buffer, index, 0);
        }

        // A real-time consumer that falls behind drops events, and every drop makes the socket
        // owners learned before it unusable. The data events are thrown away after the read, but
        // they still take buffer space: the pool therefore keeps room for a burst instead of the
        // default few buffers.
        var minimumBuffers = Math.Max(TraceMinimumBuffersFloor, Environment.ProcessorCount * 2);
        var maximumBuffers = Math.Max(TraceMaximumBuffersFloor, minimumBuffers * 2);
        var properties = new EventTraceProperties
        {
            Wnode = new WnodeHeader
            {
                BufferSize = (uint)(size + nameBytes),
                Flags = EtwNative.WnodeFlagTracedGuid,
                ClientContext = 1,
            },
            BufferSize = TraceBufferSizeKb,
            MinimumBuffers = (uint)minimumBuffers,
            MaximumBuffers = (uint)maximumBuffers,
            LogFileMode = EtwNative.EventTraceRealTimeMode,
            FlushTimer = 1,
            LogFileNameOffset = 0,
            LoggerNameOffset = (uint)size,
        };
        Marshal.StructureToPtr(properties, buffer, false);

        var name = Marshal.StringToHGlobalUni(sessionName);
        try
        {
            for (var offset = 0; offset < nameBytes; offset++)
            {
                Marshal.WriteByte(buffer, size + offset, Marshal.ReadByte(name, offset));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(name);
        }

        // The logger name must stay valid until the trace is closed: point at the copy
        // inside the properties buffer instead of the temporary allocation above.
        namePointer = IntPtr.Add(buffer, nameOffset);
        return buffer;
    }

    private void OpenTrace()
    {
        var logfileSize = Marshal.SizeOf<EventTraceLogfile>();
        _logfileBuffer = Marshal.AllocHGlobal(logfileSize);
        for (var index = 0; index < logfileSize; index++)
        {
            Marshal.WriteByte(_logfileBuffer, index, 0);
        }

        _callback = OnRecord;
        var logfile = new EventTraceLogfile
        {
            LoggerName = _nameBuffer,
            ProcessTraceMode = EtwNative.ProcessTraceModeRealTime | EtwNative.ProcessTraceModeEventRecord,
            EventRecordCallback = Marshal.GetFunctionPointerForDelegate(_callback),
        };
        Marshal.StructureToPtr(logfile, _logfileBuffer, false);

        _traceHandle = EtwNative.OpenTraceW(_logfileBuffer);
        if (_traceHandle == 0 || _traceHandle == ulong.MaxValue)
        {
            var code = Marshal.GetLastWin32Error();
            throw new EtwSourceException("OpenTrace failed with code " + code, code);
        }

        // A failed frequency query leaves the counter unusable; timestamps then fall back
        // to the wall clock of the callback instead of inventing a bogus time.
        _qpcFrequency = QueryPerformanceFrequency(out var frequency) != 0 ? frequency : 0;
    }

    private void TraceLoop()
    {
        var handles = Marshal.AllocHGlobal(sizeof(ulong));
        try
        {
            Marshal.WriteInt64(handles, unchecked((long)_traceHandle));
            _wallStart = DateTimeOffset.UtcNow;
            _qpcStart = QueryPerformanceCounter(out var counter) != 0 ? counter : 0;
            var code = EtwNative.ProcessTrace(handles, 1, IntPtr.Zero, IntPtr.Zero);
            if (code != EtwNative.ErrorSuccess && Volatile.Read(ref _stopping) == 0)
            {
                Faulted?.Invoke(new EtwSourceException("ProcessTrace stopped with code " + code, code));
            }
        }
        catch (Exception exception)
        {
            if (Volatile.Read(ref _stopping) == 0)
            {
                Faulted?.Invoke(new EtwSourceException("trace thread failed: " + exception.Message, 0));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(handles);
        }
    }

    private void OnRecord(IntPtr eventRecord)
    {
        Interlocked.Increment(ref _recordsSeen);
        try
        {
            var record = Marshal.PtrToStructure<EventRecordHeader>(eventRecord);
            var descriptor = record.EventHeader.EventDescriptor;
            if (!EtwEventIds.IsWanted(descriptor.Id))
            {
                return;
            }

            var provider = record.EventHeader.ProviderId;
            EtwObservation? observation = null;
            if (provider == AfdProviderId)
            {
                observation = BuildAfdObservation(eventRecord, record, descriptor);
            }
            else if (provider == DnsProviderId)
            {
                observation = BuildDnsObservation(eventRecord, record, descriptor);
            }

            if (observation == null)
            {
                return;
            }

            Interlocked.Increment(ref _recordsRelevant);
            Observation?.Invoke(observation);
        }
        catch
        {
            // A malformed event must never break the trace thread.
        }
    }

    private EtwObservation? BuildAfdObservation(IntPtr eventRecord, EventRecordHeader record, EventDescriptor descriptor)
    {
        var eventId = descriptor.Id;
        EtwObservationKind kind;
        if (eventId == EtwEventIds.AfdSocketCreate)
        {
            kind = EtwObservationKind.SocketCreated;
        }
        else if (eventId == EtwEventIds.AfdSocketClose)
        {
            kind = EtwObservationKind.SocketClosed;
        }
        else if (eventId == EtwEventIds.AfdSocketCleanup)
        {
            kind = EtwObservationKind.SocketCleanup;
        }
        else if (EtwEventIds.IsAfdConnectEvent(eventId))
        {
            kind = EtwObservationKind.ConnectAttempt;
        }
        else
        {
            return null;
        }

        ulong? endpoint = null;
        if (_reader.TryGetPointer(eventRecord, "Endpoint", out var endpointValue))
        {
            endpoint = endpointValue;
        }

        int? owner = null;
        if (kind == EtwObservationKind.SocketCreated && _reader.TryGetPointer(eventRecord, "ProcessId", out var ownerValue))
        {
            if (ownerValue > 0 && ownerValue <= int.MaxValue)
            {
                owner = (int)ownerValue;
            }
        }

        uint? status = null;
        if (kind == EtwObservationKind.ConnectAttempt && _reader.TryGetUInt32(eventRecord, "Status", out var statusValue))
        {
            status = statusValue;
        }

        byte[]? address = null;
        uint? addressLength = null;
        if (kind == EtwObservationKind.ConnectAttempt && EtwEventIds.IsAfdConnectEventWithAddress(eventId))
        {
            address = _reader.TryGetBytes(eventRecord, "Address", 64);
            if (_reader.TryGetUInt32(eventRecord, "AddressLen", out var lengthValue))
            {
                addressLength = lengthValue;
            }
        }

        return new EtwObservation
        {
            Kind = kind,
            EventId = eventId,
            Version = descriptor.Version,
            Level = descriptor.Level,
            HeaderProcessId = unchecked((int)record.EventHeader.ProcessId),
            Timestamp = ToTimestamp(record.EventHeader.TimeStamp),
            EndpointId = endpoint,
            OwnerProcessId = owner,
            Status = status,
            Address = address,
            AddressLength = addressLength,
        };
    }

    private EtwObservation? BuildDnsObservation(IntPtr eventRecord, EventRecordHeader record, EventDescriptor descriptor)
    {
        var eventId = descriptor.Id;
        var isQuery = EtwEventIds.IsDnsQueryEvent(eventId);
        if (!isQuery && !EtwEventIds.IsDnsResultEvent(eventId))
        {
            return null;
        }

        var queryName = _reader.TryGetUnicodeString(eventRecord, "QueryName", TextBufferSize);
        ushort? queryType = null;
        if (_reader.TryGetUInt16(eventRecord, "QueryType", out var typeValue))
        {
            queryType = typeValue;
        }

        uint? status = null;
        if (_reader.TryGetUInt32(eventRecord, "QueryStatus", out var queryStatus))
        {
            status = queryStatus;
        }
        else if (_reader.TryGetUInt32(eventRecord, "Status", out var plainStatus))
        {
            status = plainStatus;
        }

        string? results = null;
        if (!isQuery)
        {
            results = _reader.TryGetUnicodeString(eventRecord, "QueryResults", TextBufferSize);
        }

        return new EtwObservation
        {
            Kind = isQuery ? EtwObservationKind.DnsQuery : EtwObservationKind.DnsResponse,
            EventId = eventId,
            Version = descriptor.Version,
            Level = descriptor.Level,
            HeaderProcessId = unchecked((int)record.EventHeader.ProcessId),
            Timestamp = ToTimestamp(record.EventHeader.TimeStamp),
            Status = status,
            QueryName = queryName,
            QueryTypeValue = queryType,
            QueryResults = results,
        };
    }

    private DateTimeOffset ToTimestamp(long timeStamp)
    {
        if (_qpcFrequency <= 0 || _qpcStart <= 0 || timeStamp <= 0)
        {
            return DateTimeOffset.UtcNow;
        }

        var delta = timeStamp - _qpcStart;
        if (delta < 0)
        {
            return _wallStart;
        }

        var seconds = (double)delta / _qpcFrequency;
        return _wallStart.AddTicks((long)(seconds * TimeSpan.TicksPerSecond));
    }

    private int StopSession()
    {
        if (_sessionHandle == 0)
        {
            return 0;
        }

        var buffer = CreatePropertiesBuffer(SessionName, out _, out _);
        try
        {
            var code = EtwNative.ControlTraceW(_sessionHandle, SessionName, buffer, EtwNative.EventTraceControlStop);
            // A session that is already gone is the state the caller asked for. A pending close
            // is also an accepted stop: the session disappears right after, so wait for it
            // instead of reporting a failure the caller would have to explain.
            if (code == EtwNative.ErrorCtxClosePending)
            {
                var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(2);
                while (DateTime.UtcNow < deadline && SessionExists(SessionName))
                {
                    Thread.Sleep(20);
                }

                return SessionExists(SessionName) ? code : 0;
            }

            return code == EtwNative.ErrorSuccess || code == EtwNative.ErrorWmiInstanceNotFound ? 0 : code;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
            _sessionHandle = 0;
        }
    }

    private void FreeBuffers()
    {
        if (_logfileBuffer != IntPtr.Zero)
        {
            Marshal.FreeHGlobal(_logfileBuffer);
            _logfileBuffer = IntPtr.Zero;
        }

        if (_propertiesBuffer != IntPtr.Zero)
        {
            Marshal.FreeHGlobal(_propertiesBuffer);
            _propertiesBuffer = IntPtr.Zero;
        }

        _nameBuffer = IntPtr.Zero;
    }

    [DllImport("kernel32.dll")]
    private static extern int QueryPerformanceFrequency(out long frequency);

    [DllImport("kernel32.dll")]
    private static extern int QueryPerformanceCounter(out long counter);
}

/// <summary>
/// Reads named event properties through TDH while the event record is still valid.
/// A missing or undecodable property returns false: the caller keeps no value instead
/// of inventing one.
/// </summary>
internal sealed class TdhPropertyReader : IDisposable
{
    private readonly Dictionary<string, IntPtr> _names = new(StringComparer.Ordinal);
    private IntPtr _buffer;
    private int _bufferLength;

    public bool TryGetPointer(IntPtr eventRecord, string property, out ulong value)
    {
        value = 0;
        if (!EnsureBuffer(8))
        {
            return false;
        }

        if (!TryRead(eventRecord, property, 8))
        {
            return false;
        }

        value = unchecked((ulong)Marshal.ReadInt64(_buffer));
        return true;
    }

    public bool TryGetUInt32(IntPtr eventRecord, string property, out uint value)
    {
        value = 0;
        if (!EnsureBuffer(4))
        {
            return false;
        }

        if (!TryRead(eventRecord, property, 4))
        {
            return false;
        }

        value = unchecked((uint)Marshal.ReadInt32(_buffer));
        return true;
    }

    public bool TryGetUInt16(IntPtr eventRecord, string property, out ushort value)
    {
        value = 0;
        if (!EnsureBuffer(2))
        {
            return false;
        }

        if (!TryRead(eventRecord, property, 2))
        {
            return false;
        }

        value = unchecked((ushort)Marshal.ReadInt16(_buffer));
        return true;
    }

    public byte[]? TryGetBytes(IntPtr eventRecord, string property, int size)
    {
        if (!EnsureBuffer(size))
        {
            return null;
        }

        if (!TryRead(eventRecord, property, size))
        {
            return null;
        }

        var bytes = new byte[size];
        Marshal.Copy(_buffer, bytes, 0, size);
        return bytes;
    }

    public string? TryGetUnicodeString(IntPtr eventRecord, string property, int size)
    {
        if (!EnsureBuffer(size))
        {
            return null;
        }

        if (!TryRead(eventRecord, property, size))
        {
            return null;
        }

        var bytes = new byte[size];
        Marshal.Copy(_buffer, bytes, 0, size);
        var text = System.Text.Encoding.Unicode.GetString(bytes);
        var end = text.IndexOf('\0');
        if (end >= 0)
        {
            text = text.Substring(0, end);
        }

        text = text.Trim();
        return text.Length == 0 ? null : text;
    }

    public void Dispose()
    {
        foreach (var pointer in _names.Values)
        {
            Marshal.FreeHGlobal(pointer);
        }

        _names.Clear();
        if (_buffer != IntPtr.Zero)
        {
            Marshal.FreeHGlobal(_buffer);
            _buffer = IntPtr.Zero;
            _bufferLength = 0;
        }
    }

    private bool TryRead(IntPtr eventRecord, string property, int size)
    {
        var namePointer = GetNamePointer(property);
        var descriptor = new PropertyDataDescriptor
        {
            PropertyName = namePointer,
            ArrayIndex = 0,
            Reserved = 0,
        };
        var code = EtwNative.TdhGetProperty(eventRecord, 0, IntPtr.Zero, 1, ref descriptor, (uint)size, _buffer);
        return code == EtwNative.ErrorSuccess;
    }

    private IntPtr GetNamePointer(string property)
    {
        if (_names.TryGetValue(property, out var existing))
        {
            return existing;
        }

        var pointer = Marshal.StringToHGlobalUni(property);
        _names[property] = pointer;
        return pointer;
    }

    private bool EnsureBuffer(int size)
    {
        if (_bufferLength >= size)
        {
            return true;
        }

        if (_buffer != IntPtr.Zero)
        {
            Marshal.FreeHGlobal(_buffer);
        }

        _buffer = Marshal.AllocHGlobal(size);
        _bufferLength = size;
        return true;
    }
}
