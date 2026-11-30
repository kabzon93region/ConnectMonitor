#!/usr/bin/env python3
"""Live check of the trace pipeline used by the monitor.

Starts the same ETW session the window uses, makes one DNS query and one refused
TCP connection from this process, then reports whether each event arrived with the
fields the monitor relies on. Needs an elevated console.

Usage: python scripts/live_verify.py
Log:   %TEMP%\\connectmonitor-live-verify\\verify-<timestamp>.log
Exit:  0 all checks passed, 1 a check failed, 2 no trace session (rights/layout).
"""

import datetime
import logging
import os
import queue
import socket
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

LOG_DIR = os.path.join(os.environ.get("TEMP", ROOT), "connectmonitor-live-verify")
os.makedirs(LOG_DIR, exist_ok=True)
LOG_PATH = os.path.join(
    LOG_DIR, "verify-%s.log" % datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
)
LOGGER = logging.getLogger("verify")
LOGGER.setLevel(logging.INFO)
FORMAT = logging.Formatter("[%(asctime)s] %(levelname)-5s %(message)s", "%H:%M:%S")
for handler in (
    logging.FileHandler(LOG_PATH, encoding="utf-8"),
    logging.StreamHandler(sys.stdout),
):
    handler.setFormatter(FORMAT)
    LOGGER.addHandler(handler)

import etw_events
import etw_live

AFD_GUID = "e53c6823-7bb8-44bb-90dc-3f86090d48a6"
DNS_GUID = "1c95126e-7eea-49a9-a3fe-a378b03ddb4d"
SESSION = "ConnectMonitorVerify"
COLLECT_SECONDS = 4.0


def free_port():
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


def make_query():
    name = "cm-verify-%s.example.com" % datetime.datetime.now().strftime("%H%M%S%f")
    LOGGER.info("dns query: %s", name)
    try:
        socket.getaddrinfo(name, 443)
    except socket.gaierror as exc:
        LOGGER.info("dns answer: %s (fine for a made-up name)", exc)
    return name


def make_refused(port):
    LOGGER.info("refused attempt: 127.0.0.1:%s", port)
    try:
        socket.create_connection(("127.0.0.1", port), timeout=2.0)
    except OSError as exc:
        LOGGER.info("connect result: %s", exc)


def main():
    LOGGER.info("start: live verify, pid=%s, log=%s", os.getpid(), LOG_PATH)
    problems = etw_live.check_layout()
    if problems:
        LOGGER.error("structure layout mismatch: %s", problems)
        LOGGER.error("result: FAIL - unsupported Windows build layout")
        return 2

    events = queue.Queue()
    try:
        trace = etw_live.LiveTrace(SESSION, [AFD_GUID, DNS_GUID], level=4)
        trace.start(lambda event: events.put(event))
    except etw_live.EtwError as exc:
        LOGGER.error("trace unavailable: %s (code %s)", exc, exc.code)
        if exc.code == etw_live.ERROR_ACCESS_DENIED:
            LOGGER.error("run this script in an elevated console")
        LOGGER.error("result: FAIL - no trace session")
        return 2

    LOGGER.info("== STAGE 1/3: session started, generating traffic ==")
    time.sleep(1.0)

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(3.0)
    local_port = listener.getsockname()[1]
    LOGGER.info("loopback listener: 127.0.0.1:%s", local_port)
    client = socket.create_connection(("127.0.0.1", local_port), timeout=3.0)
    accepted, _address = listener.accept()
    LOGGER.info("loopback connection established")

    name = make_query()
    closed_port = free_port()
    make_refused(closed_port)

    LOGGER.info("== STAGE 2/3: collecting events for %.0fs ==", COLLECT_SECONDS)
    collected = []
    deadline = time.monotonic() + COLLECT_SECONDS
    while time.monotonic() < deadline:
        try:
            collected.append(events.get(timeout=0.1))
        except queue.Empty:
            continue
    trace.stop()
    while True:
        try:
            collected.append(events.get_nowait())
        except queue.Empty:
            break

    LOGGER.info("== STAGE 3/3: verdict, events=%s ==", len(collected))
    histogram = {}
    for event in collected:
        histogram[event["id"]] = histogram.get(event["id"], 0) + 1
    for event_id, count in sorted(histogram.items(), key=lambda item: -item[1])[:15]:
        LOGGER.info("  id=%s count=%s", event_id, count)

    pid = os.getpid()
    dns_query = _first_dns(collected, pid, name, phase="query")
    dns_answer = _first_dns(collected, pid, name, phase="response")
    create = _first_afd_create(collected, pid)
    normalizer = etw_events.ConnectNormalizer()
    records = [record for record in (normalizer.feed(event) for event in collected) if record]
    refused = [
        record
        for record in records
        if record["pid"] == pid
        and record["result"] == "refused"
        and record["address"] == "127.0.0.1"
    ]
    loopback = [
        record
        for record in records
        if record["pid"] == pid
        and record["address"] == "127.0.0.1"
        and record["port"] == local_port
    ]

    for event in (dns_query, dns_answer, create):
        if event:
            LOGGER.info("  sample: id=%s pid=%s data=%s", event["id"], event["pid"], event["data"])
    for record in (loopback + refused)[:4]:
        LOGGER.info("  connect record: %s", record)

    checks = {
        "AFD create names this process": bool(create),
        "DNS query event names this process": bool(dns_query),
        "DNS answer event names this process": bool(dns_answer),
        "connect event has loopback address and port": bool(loopback),
    }
    ok = all(checks.values())
    for label, value in checks.items():
        LOGGER.info("%-45s %s", label, "PASS" if value else "FAIL")
    LOGGER.info("refused event observed: %s (a filtered port may time out instead)",
                "yes" if refused else "no")
    LOGGER.info("result: %s, log=%s", "OK" if ok else "FAIL", LOG_PATH)
    for sock in (client, accepted, listener):
        try:
            sock.close()
        except OSError:
            pass
    return 0 if ok else 1


def _first_dns(events, pid, name, phase):
    wanted = etw_events.DNS_QUERY_EVENTS if phase == "query" else etw_events.DNS_RESULT_EVENTS
    for event in events:
        if event["id"] not in wanted:
            continue
        data = event.get("data") or {}
        if event.get("pid") != pid:
            continue
        if str(data.get("QueryName", "")).rstrip(".").lower() != name.lower():
            continue
        return event
    return None


def _first_afd_create(events, pid):
    for event in events:
        if event["id"] != etw_events.EVENT_CREATE:
            continue
        data = event.get("data") or {}
        try:
            owner = int(str(data.get("ProcessId")), 0)
        except (TypeError, ValueError):
            continue
        if owner == pid:
            return event
    return None


if __name__ == "__main__":
    sys.exit(main())
