#!/usr/bin/env python3
"""
Process Network Monitor v4
Tracks TCP, UDP and system-wide DNS cache context for a selected process.
Requirements: Python 3.8+, psutil (pip install psutil)
Run as Administrator for full visibility.

Honest scope of what this tool can see:
  * TCP: IPv4, ESTABLISHED only, one snapshot per interval.
  * UDP: local IPv4 endpoints for the tracked processes; the remote peer is unknown.
  * DNS: the system client cache is shared by every program on the machine. DNS lines
    are context, not proof of which process made the request.
  * Names next to addresses come from that cache or from a reverse lookup, so they are
    a guess, not the host name the program actually asked for.
"""
import ctypes
import ctypes.wintypes as wintypes
import ipaddress
import json
import math
import queue
import re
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

VERSION = "4.0"
APP_TITLE = "Process Network Monitor v" + VERSION

# Settings and safety limits.
MIN_INTERVAL = 0.5
MAX_INTERVAL = 60.0
DEFAULT_INTERVAL = 1.0
DNS_REFRESH_SECONDS = 5.0
DNS_TIMEOUT_SECONDS = 10
NETSTAT_TIMEOUT_SECONDS = 5
NSLOOKUP_TIMEOUT_SECONDS = 3
MAX_LOOKUPS_PER_CYCLE = 4
MAX_OBSERVATIONS = 20000
MAX_IP_MAP = 5000
MAX_EVENTS = 20000
MAX_LOG_LINES = 20000
DRAIN_INTERVAL_MS = 150

ERROR_INSUFFICIENT_BUFFER = 122
AF_INET = 2
UDP_TABLE_OWNER_PID = 1

LIMITATIONS = (
    "TCP: IPv4, state ESTABLISHED, snapshots only - shorter connections are missed.",
    "TCP rows show local socket -> remote peer; a repeated remote peer is a new socket, not a duplicate line.",
    "UDP: local IPv4 endpoints only - remote peer, QUIC/HTTP3 targets and volumes are invisible.",
    "DNS: the system client cache is shared by all programs; it is context, not process attribution.",
    "Names next to addresses are guessed from that cache or a reverse lookup, not the requested host.",
)

IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
# RFC 2544 benchmarking block: TUN adapters of VPN/proxy clients usually answer from it,
# so these "remote" addresses are the tunnel, not the real peer.
TUNNEL_NETWORK = ipaddress.ip_network("198.18.0.0/15")


def is_tunnel_address(address):
    try:
        return ipaddress.ip_address((address or "").strip()) in TUNNEL_NETWORK
    except ValueError:
        return False


class CollectorError(RuntimeError):
    """A data source failed. An empty snapshot and a failure are different states."""


# ─── process helpers ─────────────────────────────────────────────────────────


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


# ─── observation keys ────────────────────────────────────────────────────────


def tcp_key(pid, local, remote_ip, remote_port):
    return "TCP|%s|%s|%s:%s" % (pid, local, remote_ip, remote_port)


def udp_key(pid, local_addr, local_port):
    return "UDP|%s|%s:%s" % (pid, local_addr, local_port)


# ─── external process runner ─────────────────────────────────────────────────


def _run_capture_bytes(args, timeout):
    """Run a tool with a hard timeout and return (code, stdout_bytes, stderr_bytes)."""
    try:
        completed = subprocess.run(
            args,
            capture_output=True,
            timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except FileNotFoundError as exc:
        raise CollectorError("%s not found" % args[0]) from exc
    except subprocess.TimeoutExpired as exc:
        raise CollectorError("%s timed out after %ss" % (args[0], timeout)) from exc
    except OSError as exc:
        raise CollectorError("%s failed: %s" % (args[0], exc)) from exc
    return completed.returncode, completed.stdout, completed.stderr


def _run_capture(args, timeout, encoding="oem"):
    """Same as _run_capture_bytes but decoded to text."""
    code, stdout, stderr = _run_capture_bytes(args, timeout)
    return (
        code,
        stdout.decode(encoding, errors="replace"),
        stderr.decode(encoding, errors="replace").strip(),
    )


def _failure_detail(code, err):
    detail = err[:200] if err else ""
    return ("code %s" % code) + (": " + detail if detail else "")


# ─── TCP: netstat snapshot ───────────────────────────────────────────────────


def parse_netstat_table(text):
    """ESTABLISHED IPv4 TCP rows -> list of dicts."""
    connections = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0].upper() != "TCP":
            continue
        local, remote, state, pid_text = parts[1], parts[2], parts[3], parts[4]
        if state.upper() != "ESTABLISHED":
            continue
        if "[" in remote or remote.count(":") != 1:
            continue
        remote_ip, remote_port = remote.rsplit(":", 1)
        if not remote_port.isdigit():
            continue
        connections.append(
            {
                "pid": int(pid_text) if pid_text.isdigit() else 0,
                "remote_ip": remote_ip,
                "remote_port": int(remote_port),
                "local": local,
            }
        )
    return connections


def get_all_tcp_connections():
    code, out, err = _run_capture(["netstat", "-ano"], NETSTAT_TIMEOUT_SECONDS)
    if code != 0:
        raise CollectorError("netstat failed with " + _failure_detail(code, err))
    return parse_netstat_table(out)


# ─── UDP: IP Helper API ──────────────────────────────────────────────────────


class MIB_UDPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


def _load_udp_table_function():
    api = ctypes.WinDLL("iphlpapi", use_last_error=True)
    function = api.GetExtendedUdpTable
    # DWORD GetExtendedUdpTable(PVOID, PDWORD, BOOL, ULONG ulAf,
    #                            UDP_TABLE_CLASS TableClass, ULONG Reserved)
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


# ─── DNS: system cache ───────────────────────────────────────────────────────

DNS_PS_COMMAND = (
    "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "
    "Get-DnsClientCache -RecordName * | "
    "Select-Object Name,Type,Data | ConvertTo-Json -Compress -Depth 3"
)


def parse_dns_payload(text):
    """Parse ConvertTo-Json output of the DNS cache (0, 1 or many records)."""
    payload = (text or "").strip()
    if not payload:
        return []
    try:
        data = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise CollectorError("DNS cache output is not valid JSON: %s" % exc.msg) from exc
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        raise CollectorError("unexpected DNS cache JSON shape")
    entries = []
    for item in data:
        if not isinstance(item, dict):
            continue
        name = item.get("Name")
        value = item.get("Data")
        record_type = item.get("Type")
        if isinstance(name, list):
            name = name[0] if name else None
        if isinstance(value, list):
            value = value[0] if value else None
        if name is None or value is None:
            continue
        name = str(name).strip()
        value = str(value).strip()
        if not name or not value or value == "0.0.0.0":
            continue
        entries.append(
            {
                "name": name,
                "type": str(record_type) if record_type is not None else "?",
                "data": value,
            }
        )
    return entries


def get_dns_cache_entries():
    code, out, err = _run_capture(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", DNS_PS_COMMAND],
        DNS_TIMEOUT_SECONDS,
        encoding="utf-8",
    )
    if code != 0:
        raise CollectorError("PowerShell DNS query failed with " + _failure_detail(code, err))
    return parse_dns_payload(out)


def build_ip_domain_map(entries, limit=MAX_IP_MAP):
    """IPv4 -> one cached name. Later records win, insertion order is kept bounded."""
    mapping = OrderedDict()
    for entry in entries:
        address = (entry.get("data") or "").strip()
        name = (entry.get("name") or "").strip()
        if not name or not IPV4_RE.match(address):
            continue
        if address in mapping:
            mapping.move_to_end(address)
        mapping[address] = name
    while len(mapping) > limit:
        mapping.popitem(last=False)
    return mapping


def get_dns_cache_ipmap():
    return dict(build_ip_domain_map(get_dns_cache_entries()))


# ─── reverse lookup (bounded, subprocess only) ───────────────────────────────

NSLOOKUP_LABELS = ("name", "имя")


def parse_nslookup_output(text):
    for line in (text or "").splitlines():
        stripped = line.strip()
        if ":" not in stripped:
            continue
        label, value = stripped.split(":", 1)
        if label.strip().lower() in NSLOOKUP_LABELS:
            host = value.strip().rstrip(".")
            return host or None
    return None


def resolve_ip(ip, timeout=NSLOOKUP_TIMEOUT_SECONDS):
    """Best-effort PTR name; None on failure. Never blocks longer than the timeout."""
    if not IPV4_RE.match((ip or "").strip()):
        return None
    try:
        code, stdout, _stderr = _run_capture_bytes(["nslookup", ip], timeout)
    except CollectorError:
        return None
    if code != 0:
        return None
    for encoding in ("utf-8", "oem"):
        name = parse_nslookup_output(stdout.decode(encoding, errors="replace"))
        if name:
            return name
    return None


# ─── export ──────────────────────────────────────────────────────────────────


def build_export_text(process_name, target_pids, started_at, stats, events, version=VERSION):
    """Session export built from exactly what the user can see in the journal."""
    lines = [
        "Process Network Monitor v%s - session export" % version,
        "Process filter: %s" % (process_name or "-"),
        "Target PIDs at export: %s"
        % (", ".join(str(pid) for pid in sorted(target_pids)) or "-"),
        "Session started: %s" % (started_at or "-"),
        "Exported: %s" % datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "Unique observations: %s | Names seen: %s | IP map entries: %s"
        % (
            stats.get("observations", 0),
            stats.get("domains", 0),
            stats.get("ip_map", 0),
        ),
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
        dns_collector=get_dns_cache_entries,
        resolver=resolve_ip,
    ):
        super().__init__(name="connectmonitor-worker", daemon=True)
        self.process_name = process_name
        self.interval = interval
        self.include_children = include_children
        self.out_queue = out_queue
        self.command_queue = command_queue
        self.stop_event = stop_event
        self.process_snapshot = process_snapshot
        self.tcp_collector = tcp_collector
        self.udp_collector = udp_collector
        self.dns_collector = dns_collector
        self.resolver = resolver

        self.ip_to_domain = OrderedDict()
        self.seen_connections = set()
        self.seen_domains = set()
        self.dns_names = None
        self.observations_truncated = False
        self.tunnel_noted = False
        self.lookups_left = MAX_LOOKUPS_PER_CYCLE

    # messaging -------------------------------------------------------------

    def _emit(self, message):
        self.out_queue.put(message)

    def _emit_log(self, kind, text):
        self._emit({"type": "log", "kind": kind, "text": text, "ts": _stamp()})

    def _emit_error(self, stage, exc):
        self._emit(
            {
                "type": "error",
                "text": "%s: %s" % (stage, exc),
                "ts": _stamp(),
            }
        )

    def _emit_stats(self, target_pids, tracked_pids):
        self._emit(
            {
                "type": "stats",
                "data": {
                    "observations": len(self.seen_connections),
                    "domains": len(self.seen_domains),
                    "ip_map": len(self.ip_to_domain),
                    "target": len(target_pids),
                    "tracked": len(tracked_pids),
                    "pids": sorted(target_pids)[:500],
                    "truncated": self.observations_truncated,
                },
            }
        )

    # session state ---------------------------------------------------------

    def reset_session(self):
        self.ip_to_domain.clear()
        self.seen_connections.clear()
        self.seen_domains.clear()
        self.dns_names = None
        self.observations_truncated = False
        self.tunnel_noted = False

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
            elif command == "dns":
                self._refresh_dns(force_baseline=False)

    # DNS -------------------------------------------------------------------

    def _remember_ip(self, address, name):
        if address in self.ip_to_domain:
            self.ip_to_domain.move_to_end(address)
        self.ip_to_domain[address] = name
        while len(self.ip_to_domain) > MAX_IP_MAP:
            self.ip_to_domain.popitem(last=False)

    def _refresh_dns(self, force_baseline=False):
        try:
            entries = self.dns_collector()
        except CollectorError as exc:
            self._emit_error("DNS cache", exc)
            return False
        except Exception as exc:  # noqa: BLE001 - report, keep the session alive
            self._emit_error("DNS cache", exc)
            return False

        current = OrderedDict()
        for entry in entries:
            key = (entry.get("name") or "").strip().lower()
            if not key:
                continue
            current[key] = entry
            data = (entry.get("data") or "").strip()
            if IPV4_RE.match(data):
                self._remember_ip(data, entry.get("name") or "")

        previous = self.dns_names
        self.dns_names = set(current)
        if previous is None or force_baseline:
            self._emit_log(
                "info",
                "DNS context: %s cached system names (shared by all programs, not this PID)."
                % len(current),
            )
            return True
        for key in [name for name in current if name not in previous]:
            entry = current[key]
            self._emit_log(
                "dns",
                "DNS  %s  [%s] -> %s  (system cache, not this process)"
                % (entry.get("name"), entry.get("type", "?"), entry.get("data", "")),
            )
        return True

    # names ----------------------------------------------------------------

    def _name_for_ip(self, address):
        if not address:
            return ""
        cached = self.ip_to_domain.get(address)
        if cached:
            return cached
        if is_tunnel_address(address):
            # Synthetic tunnel address: a PTR lookup can only waste time or invent a name.
            return ""
        if self.lookups_left <= 0:
            return ""
        self.lookups_left -= 1
        try:
            name = self.resolver(address)
        except Exception as exc:  # noqa: BLE001 - a failed lookup must not stop the cycle
            self._emit_error("reverse lookup", exc)
            return ""
        if name:
            self._remember_ip(address, name)
            return name
        return ""

    # collectors -----------------------------------------------------------

    def _collect_tcp(self, tracked, target):
        try:
            connections = self.tcp_collector()
        except CollectorError as exc:
            self._emit_error("TCP snapshot", exc)
            return
        except Exception as exc:  # noqa: BLE001
            self._emit_error("TCP snapshot", exc)
            return

        for connection in connections:
            pid = connection.get("pid") or 0
            if pid not in tracked:
                continue
            key = tcp_key(
                pid,
                connection.get("local", ""),
                connection.get("remote_ip", ""),
                connection.get("remote_port") or 0,
            )
            if key in self.seen_connections:
                continue
            if len(self.seen_connections) >= MAX_OBSERVATIONS:
                if not self.observations_truncated:
                    self.observations_truncated = True
                    self._emit_log(
                        "info",
                        "Observation limit reached (%s); new endpoints are no longer counted."
                        % MAX_OBSERVATIONS,
                    )
                continue
            self.seen_connections.add(key)

            remote_ip = connection.get("remote_ip", "")
            remote_port = connection.get("remote_port", 0)
            local = connection.get("local", "") or "?"
            domain = self._name_for_ip(remote_ip)
            is_child = pid not in target
            is_new_name = bool(domain and domain.lower() not in self.seen_domains)
            if domain:
                self.seen_domains.add(domain.lower())
            tag = "new" if is_new_name else ("child" if is_child else "tcp")
            label = "PID=%s" % pid + (" [child]" if is_child else "")
            suffix = ("  ~ %s" % domain) if domain else ""
            self._emit_log(
                tag,
                "TCP  %s  %s -> %s:%s%s" % (label, local, remote_ip, remote_port, suffix),
            )
            if not self.tunnel_noted and is_tunnel_address(remote_ip):
                self.tunnel_noted = True
                self._emit_log(
                    "info",
                    "Remote addresses in 198.18.0.0/15 belong to a virtual adapter "
                    "(VPN or proxy). The real peer is hidden; names can only come from the DNS cache.",
                )

    def _collect_udp(self, tracked, target):
        try:
            endpoints = self.udp_collector()
        except CollectorError as exc:
            self._emit_error("UDP snapshot", exc)
            return
        except Exception as exc:  # noqa: BLE001
            self._emit_error("UDP snapshot", exc)
            return

        for endpoint in endpoints:
            pid = endpoint.get("pid") or 0
            if pid not in tracked:
                continue
            key = udp_key(pid, endpoint.get("local_addr", ""), endpoint.get("local_port") or 0)
            if key in self.seen_connections:
                continue
            if len(self.seen_connections) >= MAX_OBSERVATIONS:
                if not self.observations_truncated:
                    self.observations_truncated = True
                    self._emit_log(
                        "info",
                        "Observation limit reached (%s); new endpoints are no longer counted."
                        % MAX_OBSERVATIONS,
                    )
                continue
            self.seen_connections.add(key)
            is_child = pid not in target
            tag = "child" if is_child else "udp"
            label = "PID=%s" % pid + (" [child]" if is_child else "")
            self._emit_log(
                tag,
                "UDP  %s  %s:%s  (local endpoint)"
                % (label, endpoint.get("local_addr", ""), endpoint.get("local_port", 0)),
            )

    # main loop ------------------------------------------------------------

    def run(self):
        last_dns_at = 0.0
        try:
            while not self.stop_event.is_set():
                cycle_start = time.monotonic()
                self.lookups_left = MAX_LOOKUPS_PER_CYCLE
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

                now = time.monotonic()
                if self.dns_names is None or (now - last_dns_at) >= DNS_REFRESH_SECONDS:
                    if self._refresh_dns():
                        last_dns_at = now

                self._collect_tcp(tracked, target_pids)
                self._collect_udp(tracked, target_pids)
                self._emit_stats(target_pids, tracked)

                pause = self.interval - (time.monotonic() - cycle_start)
                if pause <= 0:
                    pause = 0.05
                if self.stop_event.wait(pause):
                    break
        finally:
            self._emit({"type": "stopped", "ts": _stamp()})


# ─── GUI ─────────────────────────────────────────────────────────────────────


class ProcessNetworkMonitor:
    TAGS = ("time", "tcp", "udp", "dns", "new", "info", "child", "error")

    def __init__(self, root):
        self.root = root
        self.root.title(APP_TITLE + (" [ADMIN]" if is_admin() else " [limited - run as Admin]"))
        self.root.geometry("1100x760")
        self.root.minsize(880, 540)

        self.out_queue = queue.Queue()
        self.command_queue = queue.Queue()
        self.stop_event = None
        self.worker = None
        self.events = deque(maxlen=MAX_EVENTS)
        self.last_stats = {}
        self.session_started = None
        self.target_pids = set()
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
        ttk.Button(controls, text="Refresh DNS", command=self.force_refresh_dns).pack(
            side=tk.LEFT, padx=2
        )

        self.lbl_status = ttk.Label(controls, text="Ready", style="Gray.TLabel")
        self.lbl_status.pack(side=tk.RIGHT, padx=8)

        stats = ttk.Frame(self.root, padding=4)
        stats.pack(fill=tk.X, padx=8)
        self.lbl_stats = ttk.Label(
            stats,
            text="Observations: 0 | Names: 0 | IP map: 0 | PIDs: 0 (target: 0)",
        )
        self.lbl_stats.pack(side=tk.LEFT)

        limits = ttk.Frame(self.root, padding=(4, 0))
        limits.pack(fill=tk.X, padx=8)
        ttk.Label(
            limits,
            text=(
                "Scope: IPv4 TCP ESTABLISHED + local UDP endpoints. "
                "DNS lines come from the shared system cache, not from this process."
            ),
            style="Gray.TLabel",
            wraplength=1000,
        ).pack(side=tk.LEFT)

        log_frame = ttk.LabelFrame(self.root, text="Network Log", padding=4)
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
        self.log_text.tag_config("udp", foreground="#ce9178")
        self.log_text.tag_config("dns", foreground="#dcdcaa")
        self.log_text.tag_config("new", foreground="#ff6b6b")
        self.log_text.tag_config("info", foreground="#808080")
        self.log_text.tag_config("child", foreground="#c586c0")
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
        self.last_stats = {}
        self.session_started = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self._clear_log_widget()

        self.stop_event = threading.Event()
        self.out_queue = queue.Queue()
        self.command_queue = queue.Queue()
        include_children = bool(self.var_children.get())
        self.worker = MonitorWorker(
            process_name=name,
            interval=interval,
            include_children=include_children,
            out_queue=self.out_queue,
            command_queue=self.command_queue,
            stop_event=self.stop_event,
        )
        self.worker.start()

        self.btn_start.config(state=tk.DISABLED)
        self.btn_stop.config(state=tk.NORMAL)
        self.lbl_status.config(text="Monitoring...", style="Green.TLabel")
        self.lbl_stats.config(text="Observations: 0 | Names: 0 | IP map: 0 | PIDs: 0 (target: 0)")
        self._append("info", "Session start: filter=%r, every %gs, child procs=%s" % (name, interval, include_children))
        self._append("info", "DNS lines describe the shared system cache; they are not attributed to this process.")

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
            self._update_stats()
        elif kind == "cleared":
            self.events.clear()
            self.last_stats = {}
            self._clear_log_widget()
            self.lbl_stats.config(text="Observations: 0 | Names: 0 | IP map: 0 | PIDs: 0 (target: 0)")
        elif kind == "stopped":
            self.worker = None
            self.stop_event = None
            self.btn_start.config(state=tk.NORMAL)
            self.btn_stop.config(state=tk.DISABLED)
            self.lbl_status.config(text="Stopped", style="Gray.TLabel")
            self._append("info", "Collector stopped.")

    def _update_stats(self):
        data = self.last_stats
        text = (
            "Observations: %s | Names: %s | IP map: %s | PIDs: %s (target: %s)"
            % (
                data.get("observations", 0),
                data.get("domains", 0),
                data.get("ip_map", 0),
                data.get("tracked", 0),
                data.get("target", 0),
            )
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

    def force_refresh_dns(self):
        if self.worker is None:
            messagebox.showinfo(
                "DNS map",
                "Start monitoring first: the DNS map is collected in the background, "
                "not in the window thread.",
            )
            return
        self.command_queue.put("dns")
        self._append("info", "DNS refresh requested.")

    def clear_log(self):
        self.events.clear()
        self.last_stats = {}
        self._clear_log_widget()
        self.lbl_stats.config(text="Observations: 0 | Names: 0 | IP map: 0 | PIDs: 0 (target: 0)")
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
            self.target_pids,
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
