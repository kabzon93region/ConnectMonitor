#!/usr/bin/env python3
"""Controlled scenario check for the connection journal.

Runs a helper process that performs two loopback attempts:
  1. a refused connect to a closed port;
  2. an established connect to a local listener.
Then it checks what the journal confirms.

Expected today: the established socket is reported as connected; the refused attempt
leaves no socket, so nothing is reported for it. That gap is the reason for the planned
event-based source, and this check records it as evidence instead of hiding it.

Usage: python scripts/scenario_check.py
Log:   %TEMP%\\connectmonitor-scenarios\\scenario-<timestamp>.log
Exit:  0 expectations met, 1 mismatch or failure
"""

import datetime
import logging
import os
import queue
import socket
import subprocess
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

LOG_DIR = os.path.join(os.environ.get("TEMP", ROOT), "connectmonitor-scenarios")
os.makedirs(LOG_DIR, exist_ok=True)
LOG_PATH = os.path.join(
    LOG_DIR, "scenario-%s.log" % datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
)
LOGGER = logging.getLogger("scenarios")
LOGGER.setLevel(logging.INFO)
FORMAT = logging.Formatter("[%(asctime)s] %(levelname)-5s %(message)s", "%H:%M:%S")
for handler in (
    logging.FileHandler(LOG_PATH, encoding="utf-8"),
    logging.StreamHandler(sys.stdout),
):
    handler.setFormatter(FORMAT)
    LOGGER.addHandler(handler)

import ConnectMonitor as cm

CHILD_CODE = """
import socket, sys, time
refused_port = int(sys.argv[1])
open_port = int(sys.argv[2])
try:
    probe = socket.socket()
    probe.settimeout(2.0)
    probe.connect(("127.0.0.1", refused_port))
    print("refused unexpectedly succeeded")
    probe.close()
except OSError as exc:
    print("refused as expected: %s" % exc)
sock = socket.create_connection(("127.0.0.1", open_port), timeout=2.0)
print("connected", sock.getsockname())
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.bind(("127.0.0.1", 0))
print("udp-bound", udp.getsockname())
sys.stdout.flush()
time.sleep(8)
"""


def free_port():
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


def main():
    LOGGER.info("start: scenario check; log=%s", LOG_PATH)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    open_port = listener.getsockname()[1]
    refused_port = free_port()
    LOGGER.info("== STAGE 1/3: ports open=%s refused=%s ==", open_port, refused_port)

    child = subprocess.Popen(
        [sys.executable, "-c", CHILD_CODE, str(refused_port), str(open_port)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    LOGGER.info("child pid=%s", child.pid)
    accepted = None
    listener.settimeout(5.0)
    try:
        accepted, address = listener.accept()
        LOGGER.info("[1/3] listener accepted from %s", address)
    except OSError as exc:
        LOGGER.error("listener accept failed: %s", exc)

    LOGGER.info("== STAGE 2/3: worker collects the journal ==")
    out = queue.Queue()
    commands = queue.Queue()
    stop = threading.Event()
    worker = cm.MonitorWorker("python", 0.2, False, out, commands, stop)
    worker.start()
    messages = []
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        try:
            messages.append(out.get(timeout=0.1))
        except queue.Empty:
            continue
    stop.set()
    worker.join(timeout=10)
    alive = worker.is_alive()

    logs = [m for m in messages if m.get("type") == "log"]
    errors = [m for m in messages if m.get("type") == "error"]
    stats = [m["data"] for m in messages if m.get("type") == "stats"]
    for entry in logs:
        LOGGER.info("log %s", entry["text"])

    LOGGER.info("== STAGE 3/3: verdict ==")
    child_lines = [
        m["text"] for m in logs if m["text"].startswith("TCP") and ("PID=%s " % child.pid) in m["text"]
    ]
    connected_seen = any(":%s " % open_port in line and "connected" in line for line in child_lines)
    refused_seen = any(":%s " % refused_port in line for line in child_lines)
    dns_lines = [m["text"] for m in logs if m["text"].startswith("DNS")]
    udp_lines = [m["text"] for m in logs if m["text"].startswith("UDP")]
    child_udp = [line for line in udp_lines if ("PID=%s " % child.pid) in line]
    udp_has_no_state = all(
        "connected" not in line and "attempting" not in line and "local endpoint" in line
        for line in child_udp
    )

    LOGGER.info("child tcp lines=%s", child_lines)
    LOGGER.info("child udp lines=%s", child_udp)
    LOGGER.info("check connected=%s refused_absent=%s dns_absent=%s child_udp=%s udp_no_state=%s",
                connected_seen, not refused_seen, not dns_lines, bool(child_udp), udp_has_no_state)
    LOGGER.info("collector errors=%s stats=%s", len(errors), stats[-1] if stats else None)

    checks = {
        "connected socket reported": connected_seen,
        "refused attempt absent (documented gap)": not refused_seen,
        "no DNS lines": not dns_lines,
        "UDP endpoint of the child reported": bool(child_udp),
        "UDP line claims no state": udp_has_no_state,
        "no collector errors": not errors,
        "worker stopped": not alive,
        "stats received": bool(stats),
    }
    ok = all(checks.values())
    for name, value in checks.items():
        LOGGER.info("%-45s %s", name, "PASS" if value else "FAIL")
    LOGGER.info("result: %s, log=%s", "OK" if ok else "FAIL", LOG_PATH)

    if accepted is not None:
        accepted.close()
    listener.close()
    child.terminate()
    try:
        child.wait(timeout=5)
    except subprocess.TimeoutExpired:
        child.kill()
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
