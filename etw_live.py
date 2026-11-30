"""Minimal ctypes bridge to Windows ETW for connection events.

Only the parts needed by the monitor are declared: session properties, real-time
processing of EVENT_RECORD callbacks and reading named properties through TDH.

Layouts follow the Windows SDK headers (evntrace.h, evntcons.h, tdh.h) for x64. The
module is imported only when a live trace is requested; a machine without the expected
sizes reports that instead of running with a mismatched structure.
"""

import ctypes
import ctypes.wintypes as wintypes
import threading

EVENT_TRACE_REAL_TIME_MODE = 0x00000100
EVENT_TRACE_CONTROL_QUERY = 0
EVENT_TRACE_CONTROL_STOP = 1
EVENT_TRACE_CONTROL_UPDATE = 2
EVENT_CONTROL_CODE_ENABLE_PROVIDER = 1
PROCESS_TRACE_MODE_REAL_TIME = 0x00000100
PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000
ERROR_SUCCESS = 0
ERROR_ACCESS_DENIED = 5
ERROR_INVALID_PARAMETER = 87
ERROR_BAD_LENGTH = 24
ERROR_WMI_INSTANCE_NOT_FOUND = 4201
ERROR_NO_SYSTEM_RESOURCES = 1450

EXPECTED_SIZES = {
    "WNODE_HEADER": 48,
    "EVENT_TRACE_PROPERTIES": 120,
    "EVENT_TRACE_HEADER": 48,
    "EVENT_TRACE": 88,
    "TRACE_LOGFILE_HEADER": 280,
    "EVENT_TRACE_LOGFILEW": 448,
    "EVENT_RECORD": 120,
}


class EtwError(RuntimeError):
    def __init__(self, message, code=None):
        super().__init__(message)
        self.code = code


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class WNODE_HEADER(ctypes.Structure):
    """Overlays EVENT_TRACE_HEADER: both are 48 bytes on x64."""

    _fields_ = [
        ("BufferSize", wintypes.ULONG),
        ("ProviderId", wintypes.ULONG),
        ("HistoricalContext", ctypes.c_ulonglong),
        ("TimeStamp", ctypes.c_longlong),
        ("Guid", GUID),
        ("ClientContext", wintypes.ULONG),
        ("Flags", wintypes.ULONG),
    ]


class EVENT_TRACE_PROPERTIES(ctypes.Structure):
    _fields_ = [
        ("Wnode", WNODE_HEADER),
        ("BufferSize", wintypes.ULONG),
        ("MinimumBuffers", wintypes.ULONG),
        ("MaximumBuffers", wintypes.ULONG),
        ("MaximumFileSize", wintypes.ULONG),
        ("LogFileMode", wintypes.ULONG),
        ("FlushTimer", wintypes.ULONG),
        ("EnableFlags", wintypes.ULONG),
        ("AgeLimit", wintypes.LONG),
        ("NumberOfBuffers", wintypes.ULONG),
        ("FreeBuffers", wintypes.ULONG),
        ("EventsLost", wintypes.ULONG),
        ("BuffersWritten", wintypes.ULONG),
        ("LogBuffersLost", wintypes.ULONG),
        ("RealTimeBuffersLost", wintypes.ULONG),
        ("LoggerThreadId", wintypes.HANDLE),
        ("LogFileNameOffset", wintypes.ULONG),
        ("LoggerNameOffset", wintypes.ULONG),
    ]


class EVENT_TRACE_HEADER(ctypes.Structure):
    _fields_ = [
        ("Size", wintypes.USHORT),
        ("FieldTypeFlags", wintypes.USHORT),
        ("Version", wintypes.ULONG),
        ("ThreadId", wintypes.ULONG),
        ("ProcessId", wintypes.ULONG),
        ("TimeStamp", ctypes.c_longlong),
        ("Guid", GUID),
        ("ProcessorTime", ctypes.c_uint64),
    ]


class EVENT_TRACE(ctypes.Structure):
    _fields_ = [
        ("Header", EVENT_TRACE_HEADER),
        ("InstanceId", wintypes.ULONG),
        ("ParentInstanceId", wintypes.ULONG),
        ("ParentGuid", GUID),
        ("MofData", ctypes.c_void_p),
        ("MofLength", wintypes.ULONG),
        ("ClientContext", wintypes.ULONG),
    ]


class SYSTEMTIME(ctypes.Structure):
    _fields_ = [
        ("wYear", wintypes.WORD),
        ("wMonth", wintypes.WORD),
        ("wDayOfWeek", wintypes.WORD),
        ("wDay", wintypes.WORD),
        ("wHour", wintypes.WORD),
        ("wMinute", wintypes.WORD),
        ("wSecond", wintypes.WORD),
        ("wMilliseconds", wintypes.WORD),
    ]


class TIME_ZONE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("Bias", wintypes.LONG),
        ("StandardName", wintypes.WCHAR * 32),
        ("StandardDate", SYSTEMTIME),
        ("StandardBias", wintypes.LONG),
        ("DaylightName", wintypes.WCHAR * 32),
        ("DaylightDate", SYSTEMTIME),
        ("DaylightBias", wintypes.LONG),
    ]


class TRACE_LOGFILE_HEADER(ctypes.Structure):
    _fields_ = [
        ("BufferSize", wintypes.ULONG),
        ("Version", wintypes.ULONG),
        ("ProviderVersion", wintypes.ULONG),
        ("NumberOfProcessors", wintypes.ULONG),
        ("EndTime", ctypes.c_longlong),
        ("TimerResolution", wintypes.ULONG),
        ("MaximumFileSize", wintypes.ULONG),
        ("LogFileMode", wintypes.ULONG),
        ("BuffersWritten", wintypes.ULONG),
        ("LogInstanceGuid", GUID),
        ("LoggerName", wintypes.LPWSTR),
        ("LogFileName", wintypes.LPWSTR),
        ("TimeZone", TIME_ZONE_INFORMATION),
        ("BootTime", ctypes.c_longlong),
        ("PerfFreq", ctypes.c_longlong),
        ("StartTime", ctypes.c_longlong),
        ("ReservedFlags", wintypes.ULONG),
        ("BuffersLost", wintypes.ULONG),
    ]


class EVENT_TRACE_LOGFILEW(ctypes.Structure):
    _fields_ = [
        ("LogFileName", wintypes.LPWSTR),
        ("LoggerName", wintypes.LPWSTR),
        ("CurrentTime", ctypes.c_longlong),
        ("BuffersRead", wintypes.ULONG),
        ("ProcessTraceMode", wintypes.ULONG),
        ("CurrentEvent", EVENT_TRACE),
        ("LogfileHeader", TRACE_LOGFILE_HEADER),
        ("BufferCallback", ctypes.c_void_p),
        ("BufferSize", wintypes.ULONG),
        ("Filled", wintypes.ULONG),
        ("EventsLost", wintypes.ULONG),
        ("EventRecordCallback", ctypes.c_void_p),
        ("IsKernelTrace", wintypes.ULONG),
        ("Context", ctypes.c_void_p),
    ]


class EVENT_DESCRIPTOR(ctypes.Structure):
    _fields_ = [
        ("Id", wintypes.USHORT),
        ("Version", ctypes.c_ubyte),
        ("Channel", ctypes.c_ubyte),
        ("Level", ctypes.c_ubyte),
        ("Opcode", ctypes.c_ubyte),
        ("Task", wintypes.USHORT),
        ("Keyword", ctypes.c_ulonglong),
    ]


class ETW_BUFFER_CONTEXT(ctypes.Structure):
    _fields_ = [
        ("ProcessorNumber", ctypes.c_ubyte),
        ("Alignment", ctypes.c_ubyte),
        ("ProcessorIndex", wintypes.USHORT),
        ("LoggerId", wintypes.USHORT),
    ]


class EVENT_HEADER(ctypes.Structure):
    _fields_ = [
        ("Size", wintypes.USHORT),
        ("HeaderType", wintypes.USHORT),
        ("Flags", wintypes.USHORT),
        ("EventProperty", wintypes.USHORT),
        ("ThreadId", wintypes.ULONG),
        ("ProcessId", wintypes.ULONG),
        ("TimeStamp", ctypes.c_longlong),
        ("ProviderId", GUID),
        ("EventDescriptor", EVENT_DESCRIPTOR),
        ("ProcessorTime", ctypes.c_uint64),
        ("ActivityId", GUID),
    ]


class EVENT_RECORD(ctypes.Structure):
    _fields_ = [
        ("EventHeader", EVENT_HEADER),
        ("BufferContext", ETW_BUFFER_CONTEXT),
        ("ExtendedDataCount", wintypes.USHORT),
        ("UserDataLength", wintypes.USHORT),
        ("ExtendedData", ctypes.c_void_p),
        ("UserData", ctypes.c_void_p),
        ("UserContext", ctypes.c_void_p),
    ]


class PROPERTY_DATA_DESCRIPTOR(ctypes.Structure):
    _fields_ = [
        ("PropertyName", ctypes.c_ulonglong),
        ("ArrayIndex", wintypes.ULONG),
        ("Reserved", wintypes.ULONG),
    ]


def check_layout():
    """Return a list of structures whose size differs from the SDK layout."""
    expected = {
        WNODE_HEADER: EXPECTED_SIZES["WNODE_HEADER"],
        EVENT_TRACE_PROPERTIES: EXPECTED_SIZES["EVENT_TRACE_PROPERTIES"],
        EVENT_TRACE_HEADER: EXPECTED_SIZES["EVENT_TRACE_HEADER"],
        EVENT_TRACE: EXPECTED_SIZES["EVENT_TRACE"],
        TRACE_LOGFILE_HEADER: EXPECTED_SIZES["TRACE_LOGFILE_HEADER"],
        EVENT_TRACE_LOGFILEW: EXPECTED_SIZES["EVENT_TRACE_LOGFILEW"],
        EVENT_RECORD: EXPECTED_SIZES["EVENT_RECORD"],
    }
    problems = []
    for structure, size in expected.items():
        actual = ctypes.sizeof(structure)
        if actual != size:
            problems.append("%s: %s != %s" % (structure.__name__, actual, size))
    return problems


def _advapi():
    api = ctypes.WinDLL("advapi32", use_last_error=True)
    api.StartTraceW.argtypes = [ctypes.POINTER(wintypes.ULONG), wintypes.LPCWSTR, ctypes.c_void_p]
    api.StartTraceW.restype = wintypes.ULONG
    api.ControlTraceW.argtypes = [
        ctypes.c_ulonglong,
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        wintypes.ULONG,
    ]
    api.ControlTraceW.restype = wintypes.ULONG
    api.EnableTraceEx2.argtypes = [
        ctypes.c_ulonglong,
        ctypes.POINTER(GUID),
        wintypes.ULONG,
        ctypes.c_ubyte,
        ctypes.c_ulonglong,
        ctypes.c_ulonglong,
        ctypes.c_ulonglong,
        wintypes.ULONG,
        ctypes.c_void_p,
    ]
    api.EnableTraceEx2.restype = wintypes.ULONG
    return api


def query_session(name):
    """Read properties of an existing real-time session (no privileges needed)."""
    api = _advapi()
    buffer = ctypes.create_string_buffer(ctypes.sizeof(EVENT_TRACE_PROPERTIES) + 4096)
    properties = ctypes.cast(buffer, ctypes.POINTER(EVENT_TRACE_PROPERTIES))
    properties.contents.Wnode.BufferSize = len(buffer)
    properties.contents.LoggerNameOffset = ctypes.sizeof(EVENT_TRACE_PROPERTIES)
    code = api.ControlTraceW(0, name, buffer, EVENT_TRACE_CONTROL_QUERY)
    if code != ERROR_SUCCESS:
        raise EtwError("ControlTrace(query) failed with %s" % code, code)
    data = properties.contents
    logger_name = ctypes.wstring_at(
        ctypes.addressof(buffer) + data.LoggerNameOffset
    ) if data.LoggerNameOffset else ""
    return {
        "name": logger_name,
        "events_lost": data.EventsLost,
        "buffers_written": data.BuffersWritten,
        "log_file_mode": data.LogFileMode,
        "logger_thread": data.LoggerThreadId,
        "buffer_size": data.BufferSize,
    }


WNODE_FLAG_TRACED_GUID = 0x00020000
INVALID_HANDLE_VALUE = 0xFFFFFFFFFFFFFFFF


def _session_buffer(name):
    """EVENT_TRACE_PROPERTIES followed by the logger name, as the API expects."""
    size = ctypes.sizeof(EVENT_TRACE_PROPERTIES)
    buffer = ctypes.create_string_buffer(size + (len(name) + 1) * 2 + 8)
    properties = ctypes.cast(buffer, ctypes.POINTER(EVENT_TRACE_PROPERTIES))
    properties.contents.Wnode.BufferSize = len(buffer)
    properties.contents.Wnode.Flags = WNODE_FLAG_TRACED_GUID
    properties.contents.LoggerNameOffset = size
    ctypes.memmove(
        ctypes.addressof(buffer) + size,
        ctypes.create_unicode_buffer(name),
        (len(name) + 1) * 2,
    )
    return buffer, properties


def guid_from_string(text):
    if not text.startswith("{"):
        text = "{" + text + "}"
    value = GUID()
    if ctypes.windll.ole32.CLSIDFromString(text, ctypes.byref(value)) != 0:
        raise EtwError("invalid provider guid: %s" % text)
    return value


def start_session(name, providers):
    """Create and start a real-time session with one or more providers enabled.

    providers: iterable of (guid_text, level, keywords).
    Raises EtwError with the Win32 code; the caller keeps working without the source.
    """
    api = _advapi()
    buffer, properties = _session_buffer(name)
    properties.contents.LogFileMode = EVENT_TRACE_REAL_TIME_MODE
    properties.contents.FlushTimer = 1
    handle = wintypes.ULONG()
    code = api.StartTraceW(ctypes.byref(handle), name, buffer)
    if code != ERROR_SUCCESS:
        raise EtwError("StartTrace failed with %s" % code, code)
    for guid_text, level, keywords in providers:
        guid = guid_from_string(guid_text)
        code = api.EnableTraceEx2(
            handle.value,
            ctypes.byref(guid),
            EVENT_CONTROL_CODE_ENABLE_PROVIDER,
            level,
            keywords,
            0,
            0,
            0,
            None,
        )
        if code != ERROR_SUCCESS:
            stop_session(name, handle.value)
            raise EtwError(
                "EnableTraceEx2 failed for %s with %s" % (guid_text, code), code
            )
    return handle.value


def stop_session(name, handle=0):
    api = _advapi()
    buffer, _properties = _session_buffer(name)
    code = api.ControlTraceW(handle, name, buffer, EVENT_TRACE_CONTROL_STOP)
    if code != ERROR_SUCCESS:
        raise EtwError("ControlTrace(stop) failed with %s" % code, code)
    return True


class TdhReader:
    """Reads named fields of an EVENT_RECORD through TDH."""

    def __init__(self):
        self.tdh = ctypes.WinDLL("tdh", use_last_error=True)
        self.tdh.TdhGetProperty.argtypes = [
            ctypes.POINTER(EVENT_RECORD),
            wintypes.ULONG,
            ctypes.c_void_p,
            wintypes.ULONG,
            ctypes.POINTER(PROPERTY_DATA_DESCRIPTOR),
            wintypes.ULONG,
            ctypes.POINTER(ctypes.c_ubyte),
        ]
        self.tdh.TdhGetProperty.restype = wintypes.ULONG

    def raw(self, record, name, size=64, index=0):
        wide = ctypes.create_unicode_buffer(name)
        descriptor = PROPERTY_DATA_DESCRIPTOR()
        descriptor.PropertyName = ctypes.cast(wide, ctypes.c_void_p).value
        descriptor.ArrayIndex = index
        buffer = (ctypes.c_ubyte * size)()
        code = self.tdh.TdhGetProperty(
            record, 0, None, 1, ctypes.byref(descriptor), size, buffer
        )
        if code != ERROR_SUCCESS:
            return None
        return bytes(buffer)

    def uint(self, record, name, size=4):
        raw = self.raw(record, name, size)
        if raw is None:
            return None
        if size == 2:
            return ctypes.c_uint16.from_buffer_copy(raw).value
        if size == 8:
            return ctypes.c_uint64.from_buffer_copy(raw).value
        return ctypes.c_uint32.from_buffer_copy(raw).value

    def pointer_value(self, record, name):
        value = self.uint(record, name, 8)
        return None if value is None else "0x%X" % value

    def text(self, record, name, size=512, index=0):
        """Unicode property; empty text means the field was absent."""
        raw = self.raw(record, name, size, index)
        if raw is None:
            return None
        text = raw.decode("utf-16-le", errors="ignore").split("\x00", 1)[0].strip()
        return text or None

    def address(self, record, name="Address"):
        """Sockaddr bytes of a binary property; the parser reads family, port and IP."""
        raw = self.raw(record, name, 64)
        if raw is None:
            return None
        return raw


DNS_EVENT_IDS = (3001, 3006, 3008, 3013, 3018, 3020)
AFD_EVENT_CREATE = 1000
RELEVANT_EVENT_IDS = frozenset(DNS_EVENT_IDS) | frozenset(
    {AFD_EVENT_CREATE, 1001, 1002, 1017, 1018, 1020, 1021}
)


class LiveTrace:
    """Real-time AFD and DNS trace: start, stream events, stop.

    process() blocks until the session is stopped, so call it from a worker thread.
    Event fields are read inside the callback, while the record is still valid.
    """

    def __init__(self, name, providers, level=5, keywords=0xFFFFFFFFFFFFFFFF):
        self.name = name
        if isinstance(providers, str):
            providers = [providers]
        self.providers = [(guid, level, keywords) for guid in providers]
        self.session_handle = 0
        self.trace_handle = INVALID_HANDLE_VALUE
        self._reader = TdhReader()
        self.on_event = None
        self.on_error = None
        self.error = None
        self._thread = None
        self._stopping = False

    def start(self, on_event):
        self.on_event = on_event
        self.session_handle = start_session(self.name, self.providers)
        try:
            self._open()
        except EtwError:
            try:
                stop_session(self.name, self.session_handle)
            finally:
                self.session_handle = 0
            raise
        self._thread = threading.Thread(target=self._run, name="etw-live", daemon=True)
        self._thread.start()
        return self

    def _run(self):
        """ProcessTrace blocks until the session closes; report failures once."""
        try:
            self.process()
        except EtwError as exc:
            self.error = exc
            if self.on_error is not None:
                try:
                    self.on_error(exc)
                except Exception:  # noqa: BLE001 - an error callback must not break the trace
                    pass

    def _open(self):
        api = _advapi()
        api.OpenTraceW.argtypes = [ctypes.POINTER(EVENT_TRACE_LOGFILEW)]
        api.OpenTraceW.restype = ctypes.c_ulonglong
        api.ProcessTrace.argtypes = [
            ctypes.POINTER(ctypes.c_ulonglong),
            wintypes.ULONG,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        api.ProcessTrace.restype = wintypes.ULONG
        api.CloseTrace.argtypes = [ctypes.c_ulonglong]
        api.CloseTrace.restype = wintypes.ULONG

        callback_type = ctypes.WINFUNCTYPE(None, ctypes.POINTER(EVENT_RECORD))

        def dispatch(record):
            try:
                self._dispatch(record)
            except Exception:  # noqa: BLE001 - a callback must never raise into ETW
                pass

        self._callback = callback_type(dispatch)
        logfile = EVENT_TRACE_LOGFILEW()
        logfile.LoggerName = self.name
        logfile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD
        logfile.EventRecordCallback = ctypes.cast(self._callback, ctypes.c_void_p)
        self._logfile = logfile
        handle = api.OpenTraceW(ctypes.byref(logfile))
        if handle == INVALID_HANDLE_VALUE:
            raise EtwError("OpenTrace failed", ctypes.get_last_error())
        self.trace_handle = handle

    def _dispatch(self, record):
        header = record.contents.EventHeader
        event_id = header.EventDescriptor.Id
        if event_id not in RELEVANT_EVENT_IDS:
            return  # data-transfer events dominate the stream and carry nothing we need
        data = {"ProcessId": str(header.ProcessId)}
        if event_id in DNS_EVENT_IDS:
            name = self._reader.text(record, "QueryName")
            if name:
                data["QueryName"] = name
            query_type = self._reader.uint(record, "QueryType", 2)
            if query_type is not None:
                data["QueryType"] = str(query_type)
            status = self._reader.uint(record, "QueryStatus", 4)
            if status is None:
                status = self._reader.uint(record, "Status", 4)
            if status is not None:
                data["Status"] = str(status)
            result = self._reader.text(record, "QueryResults", 512)
            if result:
                data["QueryResults"] = result
        else:
            endpoint = self._reader.pointer_value(record, "Endpoint")
            if endpoint is not None:
                data["Endpoint"] = endpoint
            if event_id == AFD_EVENT_CREATE:
                # The AFD create event names the owning process in its payload (a
                # pointer-sized value); the record header holds the kernel context.
                owner = self._reader.pointer_value(record, "ProcessId")
                if owner is not None:
                    data["ProcessId"] = str(int(owner, 0)) if "0x" in owner else owner
            status = self._reader.uint(record, "Status", 4)
            if status is not None:
                data["Status"] = str(ctypes.c_uint32(status).value)
            address = self._reader.address(record)
            if address is not None:
                data["Address"] = address
        if self.on_event is not None:
            self.on_event({"id": event_id, "pid": header.ProcessId, "data": data})

    def process(self):
        api = _advapi()
        handles = (ctypes.c_ulonglong * 1)(self.trace_handle)
        code = api.ProcessTrace(handles, 1, None, None)
        if code != ERROR_SUCCESS and not self._stopping:
            raise EtwError("ProcessTrace failed with %s" % code, code)

    def stop(self):
        self._stopping = True
        if self.trace_handle != INVALID_HANDLE_VALUE:
            try:
                _advapi().CloseTrace(ctypes.c_ulonglong(self.trace_handle))
            finally:
                self.trace_handle = INVALID_HANDLE_VALUE
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None
        if self.session_handle:
            try:
                stop_session(self.name, self.session_handle)
            finally:
                self.session_handle = 0


