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

        var properties = new EventTraceProperties
        {
            Wnode = new WnodeHeader
            {
                BufferSize = (uint)(size + nameBytes),
                Flags = EtwNative.WnodeFlagTracedGuid,
                ClientContext = 1,
            },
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
