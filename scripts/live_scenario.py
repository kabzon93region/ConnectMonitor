#!/usr/bin/env python3
"""End-to-end check: the monitor worker, the live trace and the journal together.

Copies python.exe under a unique name, starts it as a child that asks DNS for a
made-up name and opens a loopback TCP connection, then runs MonitorWorker on that
name and checks the journal lines a user would see. Needs an elevated console.

Usage: python scripts/live_scenario.py
Log:   %TEMP%\\connectmonitor-live-scenario\\scenario-<timestamp>.log
Exit:  0 checks passed, 1 a check failed, 2 setup failed.
"""

import datetime
import logging
import os
import queue
import shutil
import socket
import subprocess
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

LOG_DIR = os.path.join(os.environ.get("TEMP", ROOT), "connectmonitor-live-scenario")
os.makedirs(LOG_DIR, exist_ok=True)
LOG_PATH = os.path.join(
    LOG_DIR, "scenario-%s.log" % datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
)
LOGGER = logging.getLogger("live-scenario")
LOGGER.setLevel(logging.INFO)
FORMAT = logging.Formatter("[%(asctime)s] %(levelname)-5s %(message)s", "%H:%M:%S")
for handler in (
    logging.FileHandler(LOG_PATH, encoding="utf-8"),
    logging.StreamHandler(sys.stdout),
):
    handler.setFormatter(FORMAT)
    LOGGER.addHandler(handler)

import ConnectMonitor as cm
import etw_live

CHILD_CODE = """
import socket, sys, time
name = sys.argv[1]
open_port = int(sys.argv[2])
closed_port = int(sys.argv[3])
time.sleep(2.0)
try:
    print("dns", socket.getaddrinfo(name, 443)[0][4])
except OSError as exc:
    print("dns-failed", exc)
time.sleep(0.5)
sock = socket.create_connection(("127.0.0.1", open_port), timeout=2.0)
print("connected", sock.getsockname())
probe = socket.socket()
probe.settimeout(1.0)
try:
    probe.connect(("127.0.0.1", closed_port))
    print("closed-port-connected")
except OSError as exc:
    print("closed-port", exc)
sys.stdout.flush()
time.sleep(10)
"""


def free_port():
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


def main():
    LOGGER.info("start: live scenario, log=%s", LOG_PATH)
    if not etw_live.check_layout():
        LOGGER.info("layout ok")

    workdir = os.path.join(
        os.environ.get("TEMP", ROOT),
        "cm-live-scenario-%s" % datetime.datetime.now().strftime("%H%M%S%f"),
    )
    os.makedirs(workdir, exist_ok=True)
    child_exe = os.path.join(workdir, "cm-live-child.exe")
    try:
        shutil.copyfile(sys.executable, child_exe)
    except OSError as exc:
        LOGGER.error("cannot copy python.exe: %s", exc)
        LOGGER.error("result: FAIL - setup")
        return 2

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(5.0)
    open_port = listener.getsockname()[1]
    closed_port = free_port()
    unique_name = "cm-live-%s.example.com" % datetime.datetime.now().strftime("%H%M%S%f")
    LOGGER.info("open=%s closed=%s name=%s child=%s", open_port, closed_port, unique_name, child_exe)

    out = queue.Queue()
    commands = queue.Queue()
    stop = threading.Event()
    worker = cm.MonitorWorker(
        "cm-live-child",
        0.3,
        False,
        out,
        commands,
        stop,
        event_source_factory=lambda: etw_live.LiveTrace(
            "ConnectMonitorScenario",
            [cm.EVENT_PROVIDER_GUID, cm.DNS_PROVIDER_GUID],
            level=cm.EVENT_LEVEL,
        ),
    )
    worker.start()
    time.sleep(0.6)

    child = subprocess.Popen(
        [child_exe, "-c", CHILD_CODE, unique_name, str(open_port), str(closed_port)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    LOGGER.info("child pid=%s", child.pid)

    messages = []
    deadline = time.monotonic() + 9.0
    while time.monotonic() < deadline:
        try:
            messages.append(out.get(timeout=0.1))
        except queue.Empty:
            continue
    stop.set()
    worker.join(timeout=10)
    while True:
        try:
            messages.append(out.get_nowait())
        except queue.Empty:
            break

    logs = [message["text"] for message in messages if message.get("type") == "log"]
    errors = [message["text"] for message in messages if message.get("type") == "error"]
    for line in logs:
        LOGGER.info("log %s", line)

    pid = child.pid
    targets = [line for line in logs if line.startswith("TARGET") and unique_name in line]
    connected = [
        line
        for line in logs
        if line.startswith("TCP")
        and ("PID=%s " % pid) in line
        and (":%s " % open_port) in line
        and "connected" in line
    ]
    unavailable = [line for line in logs if "Connection events" in line and "listening" not in line]

    checks = {
        "worker found the process": bool(worker.target_pids),
        "TARGET line with the requested name": bool(targets),
        "TARGET belongs to the child pid": bool(targets) and ("PID=%s" % pid) in targets[0],
        "connected socket of the child reported": bool(connected),
        "no event-source failure": not unavailable,
        "no collector errors": not errors,
    }
    ok = all(checks.values())
    for label, value in checks.items():
        LOGGER.info("%-45s %s", label, "PASS" if value else "FAIL")
    LOGGER.info("result: %s, log=%s", "OK" if ok else "FAIL", LOG_PATH)

    child.terminate()
    try:
        child.wait(timeout=5)
    except subprocess.TimeoutExpired:
        child.kill()
    listener.close()
    try:
        shutil.rmtree(workdir, ignore_errors=True)
    except OSError:
        pass
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
