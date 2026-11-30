#!/usr/bin/env python3
"""
Connection Monitor v5.2
Shows TCP connection attempts and local UDP endpoints of the selected processes.

Requirements: Python 3.8+, psutil (pip install psutil)
Run as Administrator for sockets of other users' processes.

What this tool can and cannot see:
  * TCP: IPv4, states ESTABLISHED and SYN_SENT, one snapshot per interval.
  * UDP: local IPv4 endpoints of the tracked processes. Windows reports no peer and no
    state for an endpoint, so a UDP line never claims a target or a result.
  * The requested target (domain, URL, host from the application settings) is not part
    of the socket data. A line shows the local socket and the address it talks to.
  * A refused or timed-out attempt leaves no socket behind, so a missing line is not a
    proof that nothing was tried.
  * "connected" means the TCP connection is established. Login, the request and the
    server answer are not observed.
"""
import ctypes
import ctypes.wintypes as wintypes
import math
import queue
import socket
import struct
import subprocess
import threading
import time
import tkinter as tk
from collections import OrderedDict, deque
from datetime import datetime
from tkinter import filedialog, messagebox, scrolledtext, ttk

import psutil

import etw_events

VERSION = "5.2"
APP_TITLE = "Connection Monitor v" + VERSION

# Settings and safety limits.
MIN_INTERVAL = 0.5
MAX_INTERVAL = 60.0
DEFAULT_INTERVAL = 1.0
NETSTAT_TIMEOUT_SECONDS = 5
MAX_SOCKETS = 20000
MAX_EVENTS = 20000
MAX_LOG_LINES = 20000
DRAIN_INTERVAL_MS = 150
EVENT_DEDUPE_SECONDS = 5.0
TARGET_DEDUPE_SECONDS = 60.0
MAX_DEDUPE_KEYS = 4000
EVENT_LEVEL = 4  # informational: the connection and DNS events we need are level 4
EVENT_PROVIDER_GUID = "e53c6823-7bb8-44bb-90dc-3f86090d48a6"
DNS_PROVIDER_GUID = "1c95126e-7eea-49a9-a3fe-a378b03ddb4d"
EVENT_SESSION_NAME = "ConnectMonitorLive"

# IP Helper table used for UDP endpoints.
AF_INET = 2
UDP_TABLE_OWNER_PID = 1
ERROR_INSUFFICIENT_BUFFER = 122

# Only these states show an outgoing attempt worth reporting.
STATE_LABELS = {
    "ESTABLISHED": "connected",
    "SYN_SENT": "attempting",
}

LIMITATIONS = (
    "Line order: process -> peer it connects to (local socket) -> confirmed state.",
    "TARGET lines are DNS queries made by the selected process itself; the shared system cache is never read.",
    "TCP: IPv4, states ESTABLISHED and SYN_SENT, one snapshot per interval.",
    "UDP shows the local IPv4 endpoint of the process; Windows reports no peer and no state for it, so none is printed.",
    "The requested target (domain, URL, host from the application) is not in socket data; "
    "the peer address is the confirmed socket target, not the requested domain.",
    "A refused or timed-out attempt is shown only when the connection event source reports it.",
    "connected means the TCP connection is established; login, the request and the server answer are not observed.",
)


class CollectorError(RuntimeError):
    """A data source failed. An empty snapshot and a failure are different states."""


# ─── helpers ─────────────────────────────────────────────────────────────────


def _stamp():
    return datetime.now().strftime("%H:%M:%S")


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def coerce_interval(text):
    """Return a usable interval or raise ValueError with a human message."""
    raw = (text or "").strip()
    if not raw:
        return DEFAULT_INTERVAL
    try:
        value = float(raw.replace(",", "."))
    except ValueError as exc:
        raise ValueError("Interval must be a number, got %r" % raw) from exc
    if not math.isfinite(value):
        raise ValueError("Interval must be a finite number")
    if value <= 0:
        raise ValueError("Interval must be greater than zero")
    return min(MAX_INTERVAL, max(MIN_INTERVAL, value))


def collect_process_snapshot():
    rows = []
    try:
        for proc in psutil.process_iter(["pid", "ppid", "name", "exe"]):
            try:
                info = proc.info
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
            rows.append(
                {
                    "pid": int(info.get("pid") or 0),
                    "ppid": int(info.get("ppid") or 0),
                    "name": info.get("name") or "",
                    "exe": info.get("exe") or "",
                }
            )
    except psutil.Error as exc:
        raise CollectorError("process scan failed: %s" % exc) from exc
    return rows


def build_children_map(rows):
    """ppid -> [pid] from one process snapshot."""
    children = {}
    for row in rows:
        children.setdefault(row["ppid"], []).append(row["pid"])
    return children


def collect_children(parent_pids, rows=None):
    """All descendants, iteratively, with a visited set (no recursion, no cycles)."""
    if rows is None:
        rows = collect_process_snapshot()
    children = build_children_map(rows)
    found = set()
    visited = set(parent_pids)
    frontier = list(parent_pids)
    while frontier:
        current = frontier.pop()
        for child in children.get(current, ()):
            if child in visited:
                continue
            visited.add(child)
            found.add(child)
            frontier.append(child)
    return found


def get_child_pids(parent_pids):
    return collect_children(parent_pids)


def find_pids_by_name(needle, rows=None):
    needle = (needle or "").strip().lower()
    if not needle:
        return set()
    if rows is None:
        rows = collect_process_snapshot()
    return {
        row["pid"]
        for row in rows
        if needle in row["name"].lower() or needle in row["exe"].lower()
    }


def tcp_key(pid, local, remote_ip, remote_port):
    return "TCP|%s|%s|%s:%s" % (pid, local, remote_ip, remote_port)


# ─── TCP snapshot ────────────────────────────────────────────────────────────


def parse_netstat_table(text):
    """Outgoing TCP rows in a reportable state, with their state kept."""
    connections = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0].upper() != "TCP":
            continue
        local, remote, state, pid_text = parts[1], parts[2], parts[3].upper(), parts[4]
        if state not in STATE_LABELS:
            continue
        if "[" in remote or remote.count(":") != 1:
            continue
        remote_ip, remote_port = remote.rsplit(":", 1)
        if not remote_port.isdigit() or int(remote_port) == 0:
            continue
        connections.append(
            {
                "pid": int(pid_text) if pid_text.isdigit() else 0,
                "state": state,
                "remote_ip": remote_ip,
                "remote_port": int(remote_port),
                "local": local,
            }
        )
    return connections


def get_all_tcp_connections():
    try:
        completed = subprocess.run(
            ["netstat", "-ano"],
            capture_output=True,
            timeout=NETSTAT_TIMEOUT_SECONDS,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except FileNotFoundError as exc:
        raise CollectorError("netstat not found") from exc
    except subprocess.TimeoutExpired as exc:
        raise CollectorError(
            "netstat timed out after %ss" % NETSTAT_TIMEOUT_SECONDS
        ) from exc
    except OSError as exc:
        raise CollectorError("netstat failed: %s" % exc) from exc
    if completed.returncode != 0:
        detail = completed.stderr.decode("oem", errors="replace").strip()[:200]
        raise CollectorError(
            "netstat exited with code %s%s"
            % (completed.returncode, (": " + detail) if detail else "")
        )
    return parse_netstat_table(completed.stdout.decode("oem", errors="replace"))


# ─── UDP endpoints ───────────────────────────────────────────────────────────


def udp_key(pid, local_addr, local_port):
    return "UDP|%s|%s:%s" % (pid, local_addr, local_port)


class MIB_UDPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


def _load_udp_table_function():
    api = ctypes.WinDLL("iphlpapi", use_last_error=True)
    function = api.GetExtendedUdpTable
    # DWORD GetExtendedUdpTable(PVOID, PDWORD, BOOL, ULONG, UDP_TABLE_CLASS, ULONG)
    function.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.BOOL,
        wintypes.ULONG,
        ctypes.c_int,
        wintypes.ULONG,
    ]
    function.restype = wintypes.ULONG
    return function


try:
    _get_extended_udp_table = _load_udp_table_function()
except (AttributeError, OSError):
    _get_extended_udp_table = None


def parse_udp_rows(raw, count):
    """Walk MIB_UDPROW_OWNER_PID rows stored after the 4-byte table count."""
    rows = []
    row_size = ctypes.sizeof(MIB_UDPROW_OWNER_PID)
    for index in range(count):
        offset = 4 + index * row_size
        if offset + row_size > len(raw):
            raise CollectorError(
                "UDP table is truncated: row %s of %s does not fit in %s bytes"
                % (index, count, len(raw))
            )
        entry = MIB_UDPROW_OWNER_PID.from_buffer_copy(raw, offset)
        port = socket.ntohs(entry.dwLocalPort)
        if port <= 0:
            continue
        rows.append(
            {
                "pid": int(entry.dwOwningPid),
                "local_addr": socket.inet_ntoa(struct.pack("<I", entry.dwLocalAddr)),
                "local_port": port,
            }
        )
    return rows


def get_all_udp_endpoints():
    if _get_extended_udp_table is None:
        raise CollectorError("IP Helper API is unavailable (Windows only)")
    table_function = _get_extended_udp_table
    size = wintypes.DWORD(0)
    code = table_function(None, ctypes.byref(size), False, AF_INET, UDP_TABLE_OWNER_PID, 0)
    if code not in (0, ERROR_INSUFFICIENT_BUFFER):
        raise CollectorError("GetExtendedUdpTable size query failed with code %s" % code)
    if size.value < 4:
        if code == 0:
            return []
        raise CollectorError("GetExtendedUdpTable reported an unusable table size")

    raw = b""
    for attempt in range(2):
        buffer = ctypes.create_string_buffer(size.value)
        code = table_function(buffer, ctypes.byref(size), False, AF_INET, UDP_TABLE_OWNER_PID, 0)
        if code == 0:
            raw = buffer.raw[: len(buffer)]
            break
        if code != ERROR_INSUFFICIENT_BUFFER or attempt == 1:
            raise CollectorError("GetExtendedUdpTable failed with code %s" % code)
    count = struct.unpack_from("<I", raw, 0)[0]
    return parse_udp_rows(raw, count)


# ─── export ──────────────────────────────────────────────────────────────────


def build_export_text(process_name, target_pids, started_at, stats, events, version=VERSION):
    """Session export built from exactly what the user can see in the journal."""
    lines = [
        "Connection Monitor v%s - session export" % version,
        "Process filter: %s" % (process_name or "-"),
        "Target PIDs seen: %s"
        % (", ".join(str(pid) for pid in sorted(target_pids)) or "-"),
        "Session started: %s" % (started_at or "-"),
        "Exported: %s" % datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "Sockets seen: %s | Active at export: %s"
        % (stats.get("sockets", 0), stats.get("active", 0)),
        "",
        "What this data can and cannot show:",
    ]
    lines.extend("  " + item for item in LIMITATIONS)
    lines.extend(["", "Journal (%s lines):" % len(events)])
    for stamp, _kind, text in events:
        lines.append("[%s] %s" % (stamp, text))
    return "\n".join(lines) + "\n"


# ─── worker thread ───────────────────────────────────────────────────────────


class MonitorWorker(threading.Thread):
    """One worker per session. Talks to the GUI only through queues."""

    def __init__(
        self,
        process_name,
        interval,
        include_children,
        out_queue,
        command_queue,
        stop_event,
        process_snapshot=collect_process_snapshot,
        tcp_collector=get_all_tcp_connections,
        udp_collector=get_all_udp_endpoints,
        include_udp=True,
        event_source_factory=None,
    ):
        super().__init__(name="connection-monitor-worker", daemon=True)
        self.process_name = process_name
        self.interval = interval
        self.include_children = include_children
        self.include_udp = include_udp
        self.out_queue = out_queue
        self.command_queue = command_queue
        self.stop_event = stop_event
        self.process_snapshot = process_snapshot
        self.tcp_collector = tcp_collector
        self.udp_collector = udp_collector
        self.event_source_factory = event_source_factory

        self.sockets = OrderedDict()
        self.udp = OrderedDict()
        self.truncated = False
        self.event_source = None
        self.event_seen = {}
        self.target_seen = {}
        self._normalizer = etw_events.ConnectNormalizer()
        self._dns = etw_events.DnsNormalizer()
        self.target_pids = set()
        self.tracked_pids = set()

    # messaging -------------------------------------------------------------

    def _emit(self, message):
        self.out_queue.put(message)

    def _emit_log(self, kind, text):
        self._emit({"type": "log", "kind": kind, "text": text, "ts": _stamp()})

    def _emit_error(self, stage, exc):
        self._emit({"type": "error", "text": "%s: %s" % (stage, exc), "ts": _stamp()})

    def _emit_stats(self, target_pids, tracked_pids, active_count):
        self._emit(
            {
                "type": "stats",
                "data": {
                    "sockets": len(self.sockets),
                    "udp": len(self.udp),
                    "active": active_count,
                    "target": len(target_pids),
                    "tracked": len(tracked_pids),
                    "pids": sorted(target_pids)[:500],
                    "truncated": self.truncated,
                },
            }
        )

    # session state ---------------------------------------------------------

    def reset_session(self):
        self.sockets.clear()
        self.udp.clear()
        self.truncated = False
        self.event_seen.clear()
        self.target_seen.clear()
        self._dns = etw_events.DnsNormalizer()

    def _handle_commands(self):
        while True:
            try:
                command = self.command_queue.get_nowait()
            except queue.Empty:
                return
            if command == "clear":
                self.reset_session()
                self._emit({"type": "cleared"})
                self._emit_log("info", "Journal and session counters cleared.")

    # journal ---------------------------------------------------------------

    def _remember_socket(self, key, connection):
        if key in self.sockets:
            self.sockets.move_to_end(key)
            return False
        if len(self.sockets) >= MAX_SOCKETS:
            if not self.truncated:
                self.truncated = True
                self._emit_log(
                    "info",
                    "Socket limit reached (%s); further sockets are not counted." % MAX_SOCKETS,
                )
            return None
        self.sockets[key] = {"state": "", "pid": 0, "local": "", "remote": ""}
        return True

    def _collect_tcp(self, tracked, target):
        try:
            connections = self.tcp_collector()
        except CollectorError as exc:
            self._emit_error("TCP snapshot", exc)
            return set()
        except Exception as exc:  # noqa: BLE001 - report and keep the loop alive
            self._emit_error("TCP snapshot", exc)
            return set()

        active = set()
        for connection in connections:
            pid = connection.get("pid") or 0
            if pid not in tracked:
                continue
            remote_ip = connection.get("remote_ip", "")
            remote_port = connection.get("remote_port") or 0
            local = connection.get("local", "") or "?"
            state = connection.get("state") or ""
            label = STATE_LABELS.get(state)
            if label is None:
                continue
            key = tcp_key(pid, local, remote_ip, remote_port)
            active.add(key)

            is_new = self._remember_socket(key, connection)
            if is_new is None:
                continue
            previous = self.sockets[key]["state"]
            self.sockets[key].update(
                {"state": label, "pid": pid, "local": local, "remote": "%s:%s" % (remote_ip, remote_port)}
            )
            is_child = pid not in target
            pid_label = "PID=%s" % pid + (" [child]" if is_child else "")
            suffix = ""
            if not is_new:
                if previous == label:
                    continue
                suffix = "  (was %s)" % previous
            tag = "child" if is_child else ("new" if is_new else "info")
            name = self._dns.name_for(pid, remote_ip)
            name_suffix = " (%s)" % name if name else ""
            self._emit_log(
                tag,
                "TCP  %s  -> %s:%s%s  (local %s)  %s%s"
                % (pid_label, remote_ip, remote_port, name_suffix, local, label, suffix),
            )
        return active

    def _collect_udp(self, tracked, target):
        """Local UDP endpoints of the tracked processes; no peer or state is invented."""
        try:
            endpoints = self.udp_collector()
        except CollectorError as exc:
            self._emit_error("UDP snapshot", exc)
            return
        except Exception as exc:  # noqa: BLE001 - report and keep the loop alive
            self._emit_error("UDP snapshot", exc)
            return

        current = set()
        for endpoint in endpoints:
            pid = endpoint.get("pid") or 0
            if pid not in tracked:
                continue
            address = endpoint.get("local_addr") or "?"
            port = endpoint.get("local_port") or 0
            if not port:
                continue
            key = udp_key(pid, address, port)
            current.add(key)
            if key in self.udp:
                continue
            if len(self.udp) >= MAX_SOCKETS:
                if not self.truncated:
                    self.truncated = True
                    self._emit_log(
                        "info",
                        "Socket limit reached (%s); further endpoints are not counted."
                        % MAX_SOCKETS,
                    )
                continue
            self.udp[key] = True
            is_child = pid not in target
            pid_label = "PID=%s" % pid + (" [child]" if is_child else "")
            self._emit_log(
                "child" if is_child else "udp",
                "UDP  %s  %s:%s  (local endpoint, peer not reported)"
                % (pid_label, address, port),
            )
        for key in list(self.udp):
            if key not in current:
                self.udp.pop(key, None)

    # event source ---------------------------------------------------------

    def _start_event_source(self):
        if self.event_source_factory is None or self.event_source is not None:
            return
        try:
            source = self.event_source_factory()
            source.start(self._on_event)
            if hasattr(source, "on_error"):
                source.on_error = self._event_source_failed
            self.event_source = source
            self._emit_log("info", "Connection events: listening for connect results.")
        except Exception as exc:  # noqa: BLE001 - the journal keeps working without it
            code = getattr(exc, "code", None)
            self.event_source = None
            suffix = " (code %s)" % code if code is not None else ""
            self._emit_log(
                "info",
                "Connection events unavailable%s: %s. Journal shows sockets only."
                % (suffix, exc),
            )

    def _event_source_failed(self, exc):
        """The trace thread stopped after a successful start; say so once."""
        code = getattr(exc, "code", None)
        suffix = " (code %s)" % code if code is not None else ""
        self._emit_log(
            "info",
            "Connection events stopped%s: %s. Journal shows sockets only." % (suffix, exc),
        )

    def _on_event(self, event):
        """Callback from the trace thread: keep it short and never raise."""
        try:
            if event.get("id") in etw_events.DNS_IDS:
                self._on_dns_event(self._dns.feed(event))
                return
            record = self._normalizer.feed(event)
        except Exception:  # noqa: BLE001 - a broken event must not stop the trace
            return
        if not record:
            return
        result = record.get("result")
        if not result or result == "connected":
            return  # success is already visible as an established socket
        pid = record.get("pid")
        if pid not in self.tracked_pids:
            return
        address = record.get("address")
        port = record.get("port")
        if not address:
            return
        key = (pid, address, port, result)
        now = time.monotonic()
        last = self.event_seen.get(key)
        if last is not None and now - last < EVENT_DEDUPE_SECONDS:
            return
        self.event_seen[key] = now
        is_child = pid not in self.target_pids
        pid_label = "PID=%s" % pid + (" [child]" if is_child else "")
        name = self._dns.name_for(pid, address)
        name_suffix = " (%s)" % name if name else ""
        target = "%s:%s%s" % (address, port if port else "?", name_suffix)
        self._emit_log(
            "warn",
            "TCP  %s  -> %s  %s  (connect event, no local socket seen)"
            % (pid_label, target, result),
        )

    def _on_dns_event(self, record):
        if not record:
            return
        pid = record.get("pid")
        if pid not in self.tracked_pids or record.get("phase") != "query":
            return
        name = record.get("name")
        key = (pid, name)
        now = time.monotonic()
        last = self.target_seen.get(key)
        if last is not None and now - last < TARGET_DEDUPE_SECONDS:
            return
        self.target_seen[key] = now
        is_child = pid not in self.target_pids
        pid_label = "PID=%s" % pid + (" [child]" if is_child else "")
        self._emit_log(
            "target",
            "TARGET  %s  %s  (DNS query made by this process)" % (pid_label, name),
        )

    @staticmethod
    def _prune_dedupe(store, window):
        """Keep the dedupe maps bounded on long sessions."""
        if len(store) < MAX_DEDUPE_KEYS:
            return
        now = time.monotonic()
        stale = [key for key, stamp in store.items() if now - stamp > window]
        for key in stale:
            store.pop(key, None)
        if len(store) >= MAX_DEDUPE_KEYS:
            ordered = sorted(store.items(), key=lambda item: item[1])
            for key, _stamp in ordered[: len(store) - MAX_DEDUPE_KEYS + 1]:
                store.pop(key, None)

    def _prune_caches(self):
        self._prune_dedupe(self.event_seen, EVENT_DEDUPE_SECONDS * 2)
        self._prune_dedupe(self.target_seen, TARGET_DEDUPE_SECONDS * 2)

    # main loop ------------------------------------------------------------

    def run(self):
        try:
            self._start_event_source()
            while not self.stop_event.is_set():
                cycle_start = time.monotonic()
                self._handle_commands()

                target_pids = set()
                tracked = set()
                try:
                    rows = self.process_snapshot()
                    target_pids = find_pids_by_name(self.process_name, rows)
                    tracked = set(target_pids)
                    if self.include_children:
                        tracked |= collect_children(target_pids, rows)
                except Exception as exc:  # noqa: BLE001 - keep the loop alive
                    self._emit_error("process scan", exc)

                self.target_pids = target_pids
                self.tracked_pids = tracked
                self._prune_caches()
                active = self._collect_tcp(tracked, target_pids)
                if self.include_udp:
                    self._collect_udp(tracked, target_pids)
                self._emit_stats(target_pids, tracked, len(active))

                pause = self.interval - (time.monotonic() - cycle_start)
                if pause <= 0:
                    pause = 0.05
                if self.stop_event.wait(pause):
                    break
        finally:
            if self.event_source is not None:
                try:
                    self.event_source.stop()
                except Exception:  # noqa: BLE001 - stop must not mask the real exit
                    self._emit_log("info", "Connection event source did not stop cleanly.")
                self.event_source = None
            self._emit({"type": "stopped", "ts": _stamp()})


# ─── GUI ─────────────────────────────────────────────────────────────────────


class ProcessNetworkMonitor:
    TAGS = ("time", "tcp", "udp", "new", "info", "child", "warn", "target", "error")

    def __init__(self, root):
        self.root = root
        self.root.title(APP_TITLE + (" [ADMIN]" if is_admin() else " [limited - run as Admin]"))
        self.root.geometry("1100x720")
        self.root.minsize(880, 520)

        self.out_queue = queue.Queue()
        self.command_queue = queue.Queue()
        self.stop_event = None
        self.worker = None
        self.events = deque(maxlen=MAX_EVENTS)
        self.last_stats = {}
        self.session_started = None
        self.target_pids = set()
        self.seen_pids = set()
        self.target_name = ""
        self.interval = DEFAULT_INTERVAL

        self._build_gui()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(DRAIN_INTERVAL_MS, self._drain_queue)

    # layout ---------------------------------------------------------------

    def _build_gui(self):
        style = ttk.Style()
        style.configure("Green.TLabel", foreground="green")
        style.configure("Red.TLabel", foreground="red")
        style.configure("Gray.TLabel", foreground="gray")

        selection = ttk.LabelFrame(self.root, text="Process Selection", padding=8)
        selection.pack(fill=tk.X, padx=8, pady=(8, 4))

        row1 = ttk.Frame(selection)
        row1.pack(fill=tk.X)

        ttk.Label(row1, text="Name:").pack(side=tk.LEFT)
        self.entry_name = ttk.Entry(row1, width=30)
        self.entry_name.pack(side=tk.LEFT, padx=(4, 8))
        self.entry_name.bind("<Return>", lambda _event: self.find_processes())

        ttk.Button(row1, text="Find", command=self.find_processes).pack(side=tk.LEFT, padx=2)
        ttk.Button(row1, text="List All", command=self.list_all_processes).pack(side=tk.LEFT, padx=2)

        ttk.Label(row1, text="  Every(s):").pack(side=tk.LEFT, padx=(12, 2))
        self.entry_interval = ttk.Entry(row1, width=5)
        self.entry_interval.pack(side=tk.LEFT)
        self.entry_interval.insert(0, "%g" % DEFAULT_INTERVAL)

        self.var_children = tk.BooleanVar(value=True)
        ttk.Checkbutton(row1, text="Child procs", variable=self.var_children).pack(
            side=tk.LEFT, padx=(12, 0)
        )

        self.var_udp = tk.BooleanVar(value=True)
        ttk.Checkbutton(row1, text="UDP endpoints", variable=self.var_udp).pack(
            side=tk.LEFT, padx=(8, 0)
        )

        row2 = ttk.Frame(selection)
        row2.pack(fill=tk.X, pady=(4, 0))
        self.lbl_pids = ttk.Label(row2, text="PIDs: -", style="Gray.TLabel")
        self.lbl_pids.pack(side=tk.LEFT)

        controls = ttk.Frame(self.root, padding=4)
        controls.pack(fill=tk.X, padx=8)

        self.btn_start = ttk.Button(controls, text="Start", command=self.start_monitoring)
        self.btn_start.pack(side=tk.LEFT, padx=2)
        self.btn_stop = ttk.Button(
            controls, text="Stop", command=self.stop_monitoring, state=tk.DISABLED
        )
        self.btn_stop.pack(side=tk.LEFT, padx=2)

        ttk.Separator(controls, orient=tk.VERTICAL).pack(side=tk.LEFT, fill=tk.Y, padx=8)

        ttk.Button(controls, text="Export", command=self.export_log).pack(side=tk.LEFT, padx=2)
        ttk.Button(controls, text="Clear", command=self.clear_log).pack(side=tk.LEFT, padx=2)

        self.lbl_status = ttk.Label(controls, text="Ready", style="Gray.TLabel")
        self.lbl_status.pack(side=tk.RIGHT, padx=8)

        stats = ttk.Frame(self.root, padding=4)
        stats.pack(fill=tk.X, padx=8)
        self.lbl_stats = ttk.Label(
            stats, text="Sockets: 0 | UDP: 0 | Active now: 0 | PIDs: 0 (target: 0)"
        )
        self.lbl_stats.pack(side=tk.LEFT)

        limits = ttk.Frame(self.root, padding=(4, 0))
        limits.pack(fill=tk.X, padx=8)
        ttk.Label(
            limits,
            text=(
                "Scope: IPv4 TCP states and IPv4 UDP local endpoints. A UDP line has no "
                "peer or state because Windows does not report them; the requested domain "
                "is not visible in socket data."
            ),
            style="Gray.TLabel",
            wraplength=1000,
        ).pack(side=tk.LEFT)

        log_frame = ttk.LabelFrame(self.root, text="Journal", padding=4)
        log_frame.pack(fill=tk.BOTH, expand=True, padx=8, pady=(4, 8))

        self.log_text = scrolledtext.ScrolledText(
            log_frame,
            wrap=tk.WORD,
            font=("Consolas", 9),
            state=tk.DISABLED,
            bg="#1e1e1e",
            fg="#d4d4d4",
            insertbackground="white",
        )
        self.log_text.pack(fill=tk.BOTH, expand=True)
        self.log_text.tag_config("time", foreground="#6a9955")
        self.log_text.tag_config("tcp", foreground="#569cd6")
        self.log_text.tag_config("udp", foreground="#4fc1ff")
        self.log_text.tag_config("new", foreground="#4ec9b0")
        self.log_text.tag_config("info", foreground="#808080")
        self.log_text.tag_config("child", foreground="#c586c0")
        self.log_text.tag_config("warn", foreground="#d7ba7d")
        self.log_text.tag_config("target", foreground="#9cdcfe")
        self.log_text.tag_config("error", foreground="#f48771")

    # process discovery ----------------------------------------------------

    def find_processes(self):
        needle = self.entry_name.get().strip()
        if not needle:
            return
        self.target_name = needle.lower()
        try:
            rows = collect_process_snapshot()
        except CollectorError as exc:
            messagebox.showerror("Process scan failed", str(exc))
            self.lbl_pids.config(text="PIDs: scan failed", style="Red.TLabel")
            return set()
        pids = find_pids_by_name(needle, rows)
        self.target_pids = pids
        names = {row["pid"]: row["name"] for row in rows}
        if pids:
            shown = ["%s(%s)" % (pid, names.get(pid, "?")) for pid in sorted(pids)[:5]]
            text = "PIDs: " + ", ".join(shown)
            if len(pids) > 5:
                text += " +%s more" % (len(pids) - 5)
            self.lbl_pids.config(text=text, style="Green.TLabel")
        else:
            self.lbl_pids.config(text="PIDs: not found", style="Red.TLabel")
        return pids

    def list_all_processes(self):
        try:
            snapshot = collect_process_snapshot()
        except CollectorError as exc:
            messagebox.showerror("Process scan failed", str(exc))
            return
        window = tk.Toplevel(self.root)
        window.title("All Processes - double-click to select")
        window.geometry("700x520")
        search_var = tk.StringVar()
        ttk.Entry(window, textvariable=search_var, width=44).pack(padx=8, pady=4)
        listing = tk.Listbox(window, font=("Consolas", 9))
        listing.pack(fill=tk.BOTH, expand=True, padx=8)

        rows = sorted(snapshot, key=lambda row: row["name"].lower())

        def refresh(filter_text=""):
            listing.delete(0, tk.END)
            needle = filter_text.lower()
            for row in rows:
                if (
                    needle
                    and needle not in row["name"].lower()
                    and needle not in row["exe"].lower()
                    and needle not in str(row["pid"])
                ):
                    continue
                listing.insert(tk.END, "%6s  %-30s  %s" % (row["pid"], row["name"], row["exe"]))

        refresh()
        search_var.trace_add("write", lambda *_args: refresh(search_var.get()))

        def on_select(_event):
            selection = listing.curselection()
            if not selection:
                return
            line = listing.get(selection[0])
            pid_text = line.split()[0]
            for row in rows:
                if str(row["pid"]) == pid_text:
                    self.entry_name.delete(0, tk.END)
                    self.entry_name.insert(0, row["name"].lower().replace(".exe", ""))
                    self.find_processes()
                    window.destroy()
                    return

        listing.bind("<Double-Button-1>", on_select)

    # monitoring lifecycle -------------------------------------------------

    def start_monitoring(self):
        name = self.entry_name.get().strip()
        if not name:
            messagebox.showwarning("Warning", "Enter a process name.")
            return
        if self.worker is not None and self.worker.is_alive():
            messagebox.showinfo("Busy", "The previous collector is still stopping.")
            return
        try:
            interval = coerce_interval(self.entry_interval.get())
        except ValueError as exc:
            messagebox.showwarning("Interval", str(exc))
            return

        self.interval = interval
        self.entry_interval.delete(0, tk.END)
        self.entry_interval.insert(0, "%g" % interval)
        self.target_name = name.lower()
        self.events.clear()
        self.seen_pids.clear()
        self.last_stats = {}
        self.session_started = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self._clear_log_widget()

        self.stop_event = threading.Event()
        self.out_queue = queue.Queue()
        self.command_queue = queue.Queue()
        include_children = bool(self.var_children.get())
        include_udp = bool(self.var_udp.get())
        self.worker = MonitorWorker(
            process_name=name,
            interval=interval,
            include_children=include_children,
            include_udp=include_udp,
            out_queue=self.out_queue,
            command_queue=self.command_queue,
            stop_event=self.stop_event,
            event_source_factory=self._make_event_source,
        )
        self.worker.start()

        self.btn_start.config(state=tk.DISABLED)
        self.btn_stop.config(state=tk.NORMAL)
        self.lbl_status.config(text="Monitoring...", style="Green.TLabel")
        self.lbl_stats.config(text="Sockets: 0 | UDP: 0 | Active now: 0 | PIDs: 0 (target: 0)")
        self._append("info", "Session start: filter=%r, every %gs, child procs=%s, UDP endpoints=%s" % (name, interval, include_children, include_udp))
        self._append("info", "TCP states are confirmed; UDP lines show the local endpoint only - Windows reports no peer or state for it.")

    def _make_event_source(self):
        """Live trace source; imported here so the window works without it."""
        import etw_live

        return etw_live.LiveTrace(
            EVENT_SESSION_NAME,
            [EVENT_PROVIDER_GUID, DNS_PROVIDER_GUID],
            level=EVENT_LEVEL,
        )

    def stop_monitoring(self):
        if self.worker is None or self.stop_event is None:
            return
        if self.stop_event.is_set():
            return
        self.stop_event.set()
        self.btn_stop.config(state=tk.DISABLED)
        self.lbl_status.config(text="Stopping...", style="Gray.TLabel")
        self._append("info", "Stop requested; waiting for the current snapshot to finish.")

    def _on_close(self):
        if self.stop_event is not None:
            self.stop_event.set()
        self.root.destroy()

    # queue bridge ---------------------------------------------------------

    def _drain_queue(self):
        processed = 0
        while processed < 300:
            try:
                message = self.out_queue.get_nowait()
            except queue.Empty:
                break
            processed += 1
            self._handle_message(message)
        self.root.after(DRAIN_INTERVAL_MS, self._drain_queue)

    def _handle_message(self, message):
        kind = message.get("type")
        if kind == "log":
            self._append(message.get("kind", "info"), message.get("text", ""), message.get("ts"))
        elif kind == "error":
            self._append("error", "ERROR: " + message.get("text", ""), message.get("ts"))
        elif kind == "stats":
            self.last_stats = message.get("data", {})
            self.target_pids = set(self.last_stats.get("pids", ()))
            self.seen_pids |= self.target_pids
            self._update_stats()
        elif kind == "cleared":
            self.events.clear()
            self.seen_pids.clear()
            self.last_stats = {}
            self._clear_log_widget()
            self.lbl_stats.config(text="Sockets: 0 | UDP: 0 | Active now: 0 | PIDs: 0 (target: 0)")
        elif kind == "stopped":
            self.worker = None
            self.stop_event = None
            self.btn_start.config(state=tk.NORMAL)
            self.btn_stop.config(state=tk.DISABLED)
            self.lbl_status.config(text="Stopped", style="Gray.TLabel")
            self._append("info", "Collector stopped.")

    def _update_stats(self):
        data = self.last_stats
        text = "Sockets: %s | UDP: %s | Active now: %s | PIDs: %s (target: %s)" % (
            data.get("sockets", 0),
            data.get("udp", 0),
            data.get("active", 0),
            data.get("tracked", 0),
            data.get("target", 0),
        )
        if data.get("truncated"):
            text += " | limit reached"
        self.lbl_stats.config(text=text)

    # journal --------------------------------------------------------------

    def _append(self, kind, text, stamp=None):
        stamp = stamp or _stamp()
        self.events.append((stamp, kind, text))
        self.log_text.config(state=tk.NORMAL)
        self.log_text.insert(tk.END, "[%s] " % stamp, "time")
        self.log_text.insert(tk.END, "%s\n" % text, kind if kind in self.TAGS else "info")
        self._trim_log_widget()
        self.log_text.see(tk.END)
        self.log_text.config(state=tk.DISABLED)

    def _trim_log_widget(self):
        last_line = int(self.log_text.index("end-1c").split(".")[0])
        if last_line > MAX_LOG_LINES:
            self.log_text.delete("1.0", "%s.0" % (last_line - MAX_LOG_LINES + 2000))

    def _clear_log_widget(self):
        self.log_text.config(state=tk.NORMAL)
        self.log_text.delete("1.0", tk.END)
        self.log_text.config(state=tk.DISABLED)

    # actions --------------------------------------------------------------

    def clear_log(self):
        self.events.clear()
        self.last_stats = {}
        self._clear_log_widget()
        self.lbl_stats.config(text="Sockets: 0 | UDP: 0 | Active now: 0 | PIDs: 0 (target: 0)")
        if self.worker is not None:
            self.command_queue.put("clear")

    def export_log(self):
        if not self.events:
            messagebox.showinfo("Info", "Nothing to export.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".log",
            filetypes=[("Log", "*.log"), ("Text", "*.txt"), ("All", "*.*")],
            initialfile="connections.log",
        )
        if not path:
            return
        text = build_export_text(
            self.target_name,
            self.seen_pids or self.target_pids,
            self.session_started or "-",
            self.last_stats,
            list(self.events),
        )
        try:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(text)
        except OSError as exc:
            messagebox.showerror("Export failed", "Could not write %s:\n%s" % (path, exc))
            return
        messagebox.showinfo("Exported", "Saved to:\n%s\n\nJournal lines: %s" % (path, len(self.events)))


if __name__ == "__main__":
    root = tk.Tk()
    ProcessNetworkMonitor(root)
    root.mainloop()
