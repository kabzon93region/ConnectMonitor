using System;
using System.Runtime.InteropServices;

namespace ConnectMonitor.Windows;

/// <summary>
/// A live trace session failed to start, stopped unexpectedly, or could not be read.
/// The Win32/ETW code is kept so a caller can tell "no rights" (5) from "no events".
/// </summary>
public sealed class EtwSourceException : Exception
{
    public EtwSourceException(string message, int code)
        : base(message)
    {
        Code = code;
    }

    /// <summary>Win32 or ETW error code; 0 when the failure has no numeric code.</summary>
    public int Code { get; }
}

/// <summary>One provider subscription: identifier, level and keyword match.</summary>
public sealed record EtwProviderSubscription(Guid ProviderId, byte Level, ulong MatchAnyKeyword)
{
    public static EtwProviderSubscription Create(string providerGuid, byte level, ulong matchAnyKeyword = ulong.MaxValue)
    {
        if (!Guid.TryParse(providerGuid, out var parsed))
        {
            throw new ArgumentException("invalid provider guid: " + providerGuid, nameof(providerGuid));
        }

        return new EtwProviderSubscription(parsed, level, matchAnyKeyword);
    }
}

/// <summary>Kinds of provider events the monitor understands.</summary>
public enum EtwObservationKind
{
    SocketCreated,
    SocketClosed,
    SocketCleanup,
    ConnectAttempt,
    DnsQuery,
    DnsResponse,
}

/// <summary>
/// One trace event converted to plain data while the event record is still valid.
/// Everything is copied out of the native record; nothing points into ETW memory.
/// </summary>
public sealed record EtwObservation
{
    public required EtwObservationKind Kind { get; init; }

    public required int EventId { get; init; }

    public required byte Version { get; init; }

    public required byte Level { get; init; }

    /// <summary>Process id from the event header. For socket creation this is the kernel context, not the owner.</summary>
    public required int HeaderProcessId { get; init; }

    public required DateTimeOffset Timestamp { get; init; }

    /// <summary>Endpoint pointer of an AFD event, when the provider reported one.</summary>
    public ulong? EndpointId { get; init; }

    /// <summary>Owning process from the socket creation payload; null when it was not readable.</summary>
    public int? OwnerProcessId { get; init; }

    /// <summary>NTSTATUS of a connect event or a DNS result.</summary>
    public uint? Status { get; init; }

    /// <summary>Raw sockaddr bytes of a connect event that carries an address.</summary>
    public byte[]? Address { get; init; }

    public uint? AddressLength { get; init; }

    /// <summary>Name requested by the process, as reported by the DNS client provider.</summary>
    public string? QueryName { get; init; }

    public ushort? QueryTypeValue { get; init; }

    /// <summary>Raw answer text of a DNS result event; addresses are extracted by the DNS normalizer.</summary>
    public string? QueryResults { get; init; }
}

/// <summary>
/// Event ids of the two providers. They are candidates taken from the provider manifests:
/// a Windows build may add ids, it does not change the meaning of these ones.
/// </summary>
public static class EtwEventIds
{
    public const int AfdSocketCreate = 1000;
    public const int AfdSocketClose = 1001;
    public const int AfdSocketCleanup = 1002;
    public const int AfdConnect = 1017;
    public const int AfdConnectWithAddress = 1018;
    public const int AfdConnectEx = 1020;
    public const int AfdConnectExWithAddress = 1021;

    public const int DnsQueryStart = 3001;
    public const int DnsQueryRequest = 3006;
    public const int DnsResult = 3008;
    public const int DnsReply = 3013;
    public const int DnsResponse = 3018;
    public const int DnsResponseEx = 3020;

    public static bool IsAfdSocketEvent(int eventId)
    {
        return eventId is AfdSocketCreate or AfdSocketClose or AfdSocketCleanup;
    }

    public static bool IsAfdConnectEvent(int eventId)
    {
        return eventId is AfdConnect or AfdConnectWithAddress or AfdConnectEx or AfdConnectExWithAddress;
    }

    public static bool IsAfdConnectEventWithAddress(int eventId)
    {
        return eventId is AfdConnectWithAddress or AfdConnectExWithAddress;
    }

    public static bool IsDnsQueryEvent(int eventId)
    {
        return eventId is DnsQueryStart or DnsQueryRequest;
    }

    public static bool IsDnsResultEvent(int eventId)
    {
        return eventId is DnsResult or DnsReply or DnsResponse or DnsResponseEx;
    }

    public static bool IsWanted(int eventId)
    {
        return IsAfdSocketEvent(eventId) || IsAfdConnectEvent(eventId) || IsDnsQueryEvent(eventId) || IsDnsResultEvent(eventId);
    }
}

/// <summary>Counters that tell a quiet trace from a trace that lost events.</summary>
public sealed record EtwLostStatistics(ulong SessionEventsLost, ulong SessionRealTimeBuffersLost, ulong ConsumerEventsLost);

/// <summary>Layouts of the ETW structures for x64, following evntrace.h and evntcons.h.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct WnodeHeader
{
    public uint BufferSize;
    public uint ProviderId;
    public ulong HistoricalContext;
    public long TimeStamp;
    public Guid Guid;
    public uint ClientContext;
    public uint Flags;
}

[StructLayout(LayoutKind.Sequential)]
internal struct EventTraceProperties
{
    public WnodeHeader Wnode;
    public uint BufferSize;
    public uint MinimumBuffers;
    public uint MaximumBuffers;
    public uint MaximumFileSize;
    public uint LogFileMode;
    public uint FlushTimer;
    public uint EnableFlags;
    public int AgeLimit;
    public uint NumberOfBuffers;
    public uint FreeBuffers;
    public uint EventsLost;
    public uint BuffersWritten;
    public uint LogBuffersLost;
    public uint RealTimeBuffersLost;
    public IntPtr LoggerThreadId;
    public uint LogFileNameOffset;
    public uint LoggerNameOffset;
}

[StructLayout(LayoutKind.Sequential)]
internal struct EventTraceHeader
{
    public ushort Size;
    public ushort FieldTypeFlags;
    public uint Version;
    public uint ThreadId;
    public uint ProcessId;
    public long TimeStamp;
    public Guid Guid;
    public ulong ProcessorTime;
}

[StructLayout(LayoutKind.Sequential)]
internal struct EventTrace
{
    public EventTraceHeader Header;
    public uint InstanceId;
    public uint ParentInstanceId;
    public Guid ParentGuid;
    public IntPtr MofData;
    public uint MofLength;
    public uint ClientContext;
}

[StructLayout(LayoutKind.Sequential)]
internal struct SystemTime
{
    public ushort Year;
    public ushort Month;
    public ushort DayOfWeek;
    public ushort Day;
    public ushort Hour;
    public ushort Minute;
    public ushort Second;
    public ushort Milliseconds;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct TimeZoneInformation
{
    // The two names are inline wide-character buffers, not pointers. Fixed buffers keep
    // the struct blittable so it can be marshaled without allocating managed strings.
    public int Bias;
    public fixed char StandardName[32];
    public SystemTime StandardDate;
    public int StandardBias;
    public fixed char DaylightName[32];
    public SystemTime DaylightDate;
    public int DaylightBias;
}

[StructLayout(LayoutKind.Sequential)]
internal struct TraceLogfileHeader
{
    public uint BufferSize;
    public uint Version;
    public uint ProviderVersion;
    public uint NumberOfProcessors;
    public long EndTime;
    public uint TimerResolution;
    public uint MaximumFileSize;
    public uint LogFileMode;
    public uint BuffersWritten;
    public Guid LogInstanceGuid;
    public IntPtr LoggerName;
    public IntPtr LogFileName;
    public TimeZoneInformation TimeZone;
    public long BootTime;
    public long PerfFreq;
    public long StartTime;
    public uint ReservedFlags;
    public uint BuffersLost;
}

[StructLayout(LayoutKind.Sequential)]
internal struct EventTraceLogfile
{
    public IntPtr LogFileName;
    public IntPtr LoggerName;
    public long CurrentTime;
    public uint BuffersRead;
    public uint ProcessTraceMode;
    public EventTrace CurrentEvent;
    public TraceLogfileHeader LogfileHeader;
    public IntPtr BufferCallback;
    public uint BufferSize;
    public uint Filled;
    public uint EventsLost;
    public IntPtr EventRecordCallback;
    public uint IsKernelTrace;
    public IntPtr Context;
}

[StructLayout(LayoutKind.Sequential)]
internal struct EventDescriptor
{
    public ushort Id;
    public byte Version;
    public byte Channel;
    public byte Level;
    public byte Opcode;
    public ushort Task;
    public ulong Keyword;
}

[StructLayout(LayoutKind.Sequential)]
internal struct EventHeader
{
    public ushort Size;
    public ushort HeaderType;
    public ushort Flags;
    public ushort EventProperty;
    public uint ThreadId;
    public uint ProcessId;
    public long TimeStamp;
    public Guid ProviderId;
    public EventDescriptor EventDescriptor;
    public ulong ProcessorTime;
    public Guid ActivityId;
}

[StructLayout(LayoutKind.Sequential)]
internal struct EtwBufferContext
{
    public byte ProcessorNumber;
    public byte Alignment;
    public ushort ProcessorIndex;
    public ushort LoggerId;
}

[StructLayout(LayoutKind.Sequential)]
internal struct EventRecordHeader
{
    public EventHeader EventHeader;
    public EtwBufferContext BufferContext;
    public ushort ExtendedDataCount;
    public ushort UserDataLength;
    public IntPtr ExtendedData;
    public IntPtr UserData;
    public IntPtr UserContext;
}

[StructLayout(LayoutKind.Sequential)]
internal struct PropertyDataDescriptor
{
    public IntPtr PropertyName;
    public uint ArrayIndex;
    public uint Reserved;
}

/// <summary>Win32 and ETW imports used by the live source.</summary>
internal static class EtwNative
{
    internal const int ErrorSuccess = 0;
    internal const int ErrorAccessDenied = 5;
    internal const int ErrorInsufficientBuffer = 122;
    internal const int ErrorAlreadyExists = 183;
    internal const int ErrorWmiInstanceNotFound = 4201;

    internal const uint EventTraceRealTimeMode = 0x00000100;
    internal const uint EventTraceControlQuery = 0;
    internal const uint EventTraceControlStop = 1;
    internal const uint EventControlCodeEnableProvider = 1;
    internal const uint ProcessTraceModeRealTime = 0x00000100;
    internal const uint ProcessTraceModeEventRecord = 0x10000000;
    internal const uint WnodeFlagTracedGuid = 0x00020000;
    internal const uint TraceLevelInformational = 4;

    [DllImport("advapi32.dll", EntryPoint = "StartTraceW", CharSet = CharSet.Unicode, SetLastError = true)]
    internal static extern int StartTraceW(out ulong sessionHandle, string sessionName, IntPtr properties);

    [DllImport("advapi32.dll", EntryPoint = "ControlTraceW", CharSet = CharSet.Unicode, SetLastError = true)]
    internal static extern int ControlTraceW(ulong sessionHandle, string? sessionName, IntPtr properties, uint controlCode);

    [DllImport("advapi32.dll", EntryPoint = "EnableTraceEx2", SetLastError = true)]
    internal static extern int EnableTraceEx2(
        ulong traceHandle,
        in Guid providerId,
        uint controlCode,
        byte level,
        ulong matchAnyKeyword,
        ulong matchAllKeyword,
        uint timeout,
        IntPtr enableParameters);

    [DllImport("advapi32.dll", EntryPoint = "OpenTraceW", CharSet = CharSet.Unicode, SetLastError = true)]
    internal static extern ulong OpenTraceW(IntPtr logfile);

    [DllImport("advapi32.dll", EntryPoint = "ProcessTrace", SetLastError = true)]
    internal static extern int ProcessTrace(IntPtr handleArray, uint handleCount, IntPtr startTime, IntPtr endTime);

    [DllImport("advapi32.dll", EntryPoint = "CloseTrace", SetLastError = true)]
    internal static extern int CloseTrace(ulong traceHandle);

    [DllImport("tdh.dll", EntryPoint = "TdhGetProperty", SetLastError = true)]
    internal static extern int TdhGetProperty(
        IntPtr eventRecord,
        uint tdhContextCount,
        IntPtr tdhContext,
        uint propertyDataCount,
        ref PropertyDataDescriptor propertyData,
        uint bufferSize,
        IntPtr buffer);
}

internal delegate void EventRecordCallback(IntPtr eventRecord);
