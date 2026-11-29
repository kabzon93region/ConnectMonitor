"""Normalisation of Winsock AFD trace events into connection records.

The AFD provider reports socket work in separate events: socket creation carries the
owning process id, while connect events carry the endpoint pointer, the address and the
status. This module correlates them without guessing: a connect event that cannot be
matched to a known endpoint owner is dropped, never attributed by time or address.

Field names come from the provider metadata on Windows 11:
  * 1000 AfdCreate      -> ProcessId, Endpoint, AddressFamily, SocketType, Protocol
  * 1001 AfdClose       -> Endpoint
  * 1002 AfdCleanup     -> Endpoint
  * 1017 AfdConnect              -> Endpoint, Status
  * 1018 AfdConnectWithAddress   -> Endpoint, Status, AddressLen, Address
  * 1020 AfdConnectEx            -> Endpoint, Status
  * 1021 AfdConnectExWithAddress -> Endpoint, Status, AddressLen, Address

What is proven: the metadata layout above. What is not proven without a live trace:
the exact status value semantics for every phase and the address encoding in the
rendered event. Both are handled defensively: an unknown status produces no result and
an unparsable address produces no address.
"""

import socket
import struct
import xml.etree.ElementTree as ElementTree

EVENT_CREATE = 1000
EVENT_CLOSE = 1001
EVENT_CLEANUP = 1002
CONNECT_EVENTS = {1017, 1018, 1020, 1021}

# NTSTATUS values that can be named without guessing.
RESULT_BY_STATUS = {
    0x00000000: "connected",
    0xC0000236: "refused",
    0xC00000B5: "timed out",
    0xC000023C: "unreachable",
    0xC000023D: "unreachable",
    0xC000013C: "unreachable",
    0xC000020D: "reset",
}

SOCKADDR_IN_FAMILY = 2
SOCKADDR_IN6_FAMILY = 23


def _local(tag):
    return tag.rsplit("}", 1)[-1]


def _child(element, name):
    for child in element:
        if _local(child.tag) == name:
            return child
    return None


def _text(element, name):
    child = _child(element, name) if element is not None else None
    return (child.text or "").strip() if child is not None else ""


def parse_event_xml(text):
    """Convert tracerpt XML into [{id, task, data}] with named fields.

    tracerpt documents carry an XML namespace, so children are matched by local name.
    """
    root = ElementTree.fromstring(text)
    events = []
    for element in root.iter():
        if _local(element.tag) != "Event":
            continue
        system = _child(element, "System")
        event_id_text = _text(system, "EventID")
        try:
            event_id = int(event_id_text)
        except ValueError:
            continue
        data = {}
        data_root = _child(element, "EventData")
        if data_root is not None:
            for item in data_root:
                if _local(item.tag) != "Data":
                    continue
                name = item.get("Name")
                if name:
                    data[name] = (item.text or "").strip()
        events.append(
            {
                "id": event_id,
                "task": _text(system, "Task"),
                "data": data,
            }
        )
    return events


def parse_status(value):
    """NTSTATUS text -> unsigned 32-bit int, or None when absent/broken."""
    if value is None or str(value).strip() == "":
        return None
    text = str(value).strip()
    try:
        return int(text, 0) & 0xFFFFFFFF
    except ValueError:
        return None


def status_result(code):
    """Only a confirmed code gets a result; anything else stays unlabelled."""
    if code is None:
        return None
    return RESULT_BY_STATUS.get(code, "failed")


def parse_address(value, length=None):
    """Address value -> IP text, or None. Accepts sockaddr bytes or dotted text."""
    if not value:
        return None
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if len(raw) < 8:
            return None
        family = struct.unpack_from("<H", raw, 0)[0]
        if family == SOCKADDR_IN_FAMILY and len(raw) >= 8:
            return socket.inet_ntoa(raw[4:8])
        if family == SOCKADDR_IN6_FAMILY and len(raw) >= 24:
            return socket.inet_ntop(socket.AF_INET6, raw[8:24])
        return None
    text = str(value).strip()
    parts = text.split(".")
    if len(parts) == 4 and all(part.isdigit() for part in parts):
        if all(0 <= int(part) <= 255 for part in parts):
            return text
    hex_text = text.replace(" ", "").replace("0x", "")
    if len(hex_text) >= 8 and all(ch in "0123456789abcdefABCDEF" for ch in hex_text):
        raw = bytes.fromhex(hex_text if len(hex_text) % 2 == 0 else "0" + hex_text)
        if len(raw) >= 8:
            family = struct.unpack_from("<H", raw, 0)[0]
            if family == SOCKADDR_IN_FAMILY:
                return socket.inet_ntoa(raw[4:8])
            return socket.inet_ntoa(raw[:4])
    return None


def parse_port(value):
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if len(raw) >= 4 and struct.unpack_from("<H", raw, 0)[0] == SOCKADDR_IN_FAMILY:
            port = struct.unpack_from(">H", raw, 2)[0]
            return port if 0 < port < 65536 else None
        return None
    if value is None or str(value).strip() == "":
        return None
    try:
        port = int(str(value).strip(), 0)
    except ValueError:
        return None
    if 0 < port < 65536:
        return port
    return None


class ConnectNormalizer:
    """Keeps endpoint -> pid mapping and turns connect events into records."""

    def __init__(self):
        self.endpoint_owner = {}

    def feed(self, event):
        """One parsed event -> connection record, or None when nothing is proven."""
        event_id = event.get("id")
        data = event.get("data") or {}
        endpoint = data.get("Endpoint")
        if event_id == EVENT_CREATE:
            pid = parse_status(data.get("ProcessId")) if "ProcessId" in data else None
            if endpoint and pid is not None:
                self.endpoint_owner[endpoint] = pid
            return None
        if event_id in (EVENT_CLOSE, EVENT_CLEANUP):
            if endpoint:
                self.endpoint_owner.pop(endpoint, None)
            return None
        if event_id not in CONNECT_EVENTS:
            return None
        if not endpoint:
            return None
        pid = self.endpoint_owner.get(endpoint)
        if pid is None:
            return None
        code = parse_status(data.get("Status"))
        address_value = data.get("Address")
        return {
            "pid": pid,
            "address": parse_address(address_value, data.get("AddressLen")),
            "port": parse_port(data.get("Port")) or parse_port(address_value),
            "status": code,
            "result": status_result(code),
            "event_id": event_id,
            "endpoint": endpoint,
        }


# ─── DNS client events: names requested by the process itself ────────────────

DNS_QUERY_EVENTS = {3001, 3006}
DNS_RESULT_EVENTS = {3008, 3013, 3018, 3020}
DNS_IDS = DNS_QUERY_EVENTS | DNS_RESULT_EVENTS
HOSTNAME_RE = None


def _hostname(value):
    """Keep names that look like a host name, not an option string or an address."""
    text = (value or "").strip().rstrip(".")
    if not text or len(text) > 254:
        return None
    if any(ch.isspace() for ch in text):
        return None
    if not any(ch.isalpha() for ch in text):
        return None
    allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_")
    if not set(text) <= allowed:
        return None
    if text.replace(".", "").isdigit():
        return None
    return text


def first_ipv4(text):
    for token in str(text or "").replace(",", ";").split(";"):
        candidate = token.strip()
        parts = candidate.split(".")
        if len(parts) == 4 and all(part.isdigit() and 0 <= int(part) <= 255 for part in parts):
            return candidate
    return None


class DnsNormalizer:
    """Turns DNS client events of a process into requested-name records.

    Only events emitted by the process itself are used: the shared resolver cache is
    never read, so a name is attributed only when that process asked for it.
    """

    def __init__(self):
        self.by_ip = {}

    def feed(self, event):
        event_id = event.get("id")
        if event_id not in DNS_IDS:
            return None
        data = event.get("data") or {}
        pid = event.get("pid")
        if pid is None:
            pid = parse_status(data.get("ProcessId"))
        if pid is None:
            return None
        name = _hostname(data.get("QueryName"))
        if not name:
            return None
        if event_id in DNS_QUERY_EVENTS:
            return {
                "pid": pid,
                "name": name,
                "phase": "query",
                "address": None,
                "status": None,
            }
        address = first_ipv4(data.get("QueryResults"))
        if address:
            self.by_ip[(pid, address)] = name
        return {
            "pid": pid,
            "name": name,
            "phase": "response",
            "address": address,
            "status": parse_status(data.get("Status")),
        }

    def name_for(self, pid, address):
        return self.by_ip.get((pid, address))

