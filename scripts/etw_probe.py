#!/usr/bin/env python3
"""Validation probe for the Windows ETW source of TCP connect events.

What it does (read-only for the system, it changes no settings):
  1. opens a loopback TCP listener on a random port;
  2. starts a private trace session for Microsoft-Windows-Winsock-AFD;
  3. makes one successful loopback connect and one refused connect;
  4. stops the trace, converts the ETL to XML and prints every connect event
     with its status code.

The session must run elevated. If the trace session cannot be created, the probe
says so instead of pretending there were no events.

Usage: python scripts/etw_probe.py
Log:   %TEMP%\\connectmonitor-etw-probe\\probe-<timestamp>.log
Exit:  0 captured and parsed, 2 trace session unavailable, 3 no connect events
"""

import datetime
import logging
import os
import socket
import subprocess
import sys
import time
import xml.etree.ElementTree as ElementTree

PROVIDER = "Microsoft-Windows-Winsock-AFD"
TRACE_NAME = "ConnectMonitorProbe"
LOG_DIR = os.path.join(os.environ.get("TEMP", os.getcwd()), "connectmonitor-etw-probe")
os.makedirs(LOG_DIR, exist_ok=True)
STAMP = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
LOG_PATH = os.path.join(LOG_DIR, "probe-%s.log" % STAMP)

LOGGER = logging.getLogger("etw-probe")
LOGGER.setLevel(logging.INFO)
FORMAT = logging.Formatter("[%(asctime)s] %(levelname)-5s %(message)s", "%H:%M:%S")
for handler in (
    logging.FileHandler(LOG_PATH, encoding="utf-8"),
    logging.StreamHandler(sys.stdout),
):
    handler.setFormatter(FORMAT)
    LOGGER.addHandler(handler)

NTSTATUS = {
    0x00000000: "success",
    0xC0000236: "connection refused",
    0xC00000B5: "io timeout",
    0xC000023C: "network unreachable",
    0xC000023D: "host unreachable",
    0xC000020D: "connection reset",
    0xC000013C: "port unreachable",
    0xC00000C4: "device busy",
    0xC0000225: "not found",
}


def run(args, timeout, name):
    LOGGER.info("run %s timeout=%ss", name, timeout)
    try:
        completed = subprocess.run(
            args,
            capture_output=True,
            timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        LOGGER.error("%s failed: %s", name, exc)
        return 1, "", str(exc)
    out = completed.stdout.decode("oem", errors="replace")
    err = completed.stderr.decode("oem", errors="replace")
    LOGGER.info("%s rc=%s", name, completed.returncode)
    return completed.returncode, out, err


def status_text(raw):
    try:
        value = int(str(raw), 0) & 0xFFFFFFFF
    except ValueError:
        return "status=%s" % raw
    return "status=0x%08X (%s)" % (value, NTSTATUS.get(value, "unknown"))


def parse_events(xml_path):
    tree = ElementTree.parse(xml_path)
    root = tree.getroot()
    events = []
    for event in root.iter("Event"):
        system = event.find("System")
        if system is None:
            continue
        task = system.findtext("Task") or ""
        event_id = system.findtext("EventID") or "?"
        payload = []
        data_root = event.find("EventData")
        if data_root is not None:
            for data in data_root.findall("Data"):
                payload.append((data.get("Name") or "?", (data.text or "").strip()))
        events.append({"task": task, "id": event_id, "data": payload})
    return events


def main():
    LOGGER.info("start: probe of %s; log=%s", PROVIDER, LOG_PATH)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    LOGGER.info("== STAGE 1/4: listener on 127.0.0.1:%s ==", port)

    etl = os.path.join(LOG_DIR, "trace-%s.etl" % STAMP)
    LOGGER.info("== STAGE 2/4: trace session ==")
    run(["logman", "stop", TRACE_NAME, "-ets"], 20, "logman stop (cleanup)")
    code, _out, err = run(
        [
            "logman",
            "create",
            "trace",
            TRACE_NAME,
            "-p",
            PROVIDER,
            "0xffffffffffffffff",
            "5",
            "-o",
            etl,
            "-f",
            "bin",
        ],
        30,
        "logman create",
    )
    if code != 0:
        LOGGER.error(
            "trace session not created (rc=%s): %s",
            code,
            (err or "").strip()[:400],
        )
        LOGGER.error(
            "result: FAIL - run this probe in an elevated console outside a restricted sandbox"
        )
        listener.close()
        LOGGER.info("log=%s", LOG_PATH)
        return 2
    code, _out, err = run(["logman", "start", TRACE_NAME], 30, "logman start")
    if code != 0:
        LOGGER.error("trace not started (rc=%s): %s", code, (err or "").strip()[:400])
        run(["logman", "delete", TRACE_NAME], 20, "logman delete")
        listener.close()
        return 2

    LOGGER.info("== STAGE 3/4: generate connects ==")
    time.sleep(0.8)
    good = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        good.settimeout(2.0)
        good.connect(("127.0.0.1", port))
        LOGGER.info("connect to listener: OK")
    finally:
        good.close()

    time.sleep(0.2)
    closed_port = 1 if port != 1 else 2
    refused = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        refused.settimeout(2.0)
        refused.connect(("127.0.0.1", closed_port))
        LOGGER.warning("connect to closed port %s unexpectedly succeeded", closed_port)
    except OSError as exc:
        LOGGER.info("connect to closed port %s failed as expected: %s", closed_port, exc)
    finally:
        refused.close()
    time.sleep(0.9)

    LOGGER.info("== STAGE 4/4: stop trace and parse ==")
    run(["logman", "stop", TRACE_NAME, "-ets"], 30, "logman stop")
    listener.close()
    if not os.path.exists(etl):
        LOGGER.error("ETL file missing: %s", etl)
        LOGGER.error("result: FAIL - trace produced no file")
        return 3
    LOGGER.info("etl bytes=%s", os.path.getsize(etl))
    xml = os.path.splitext(etl)[0] + ".xml"
    code, _out, err = run(["tracerpt", etl, "-of", "XML", "-o", xml, "-y"], 90, "tracerpt")
    if code != 0 or not os.path.exists(xml):
        LOGGER.error("tracerpt failed rc=%s: %s", code, (err or "").strip()[:400])
        return 3

    events = parse_events(xml)
    LOGGER.info("parsed events=%s", len(events))
    counts = {}
    for event in events:
        counts[event["task"]] = counts.get(event["task"], 0) + 1
    for task, count in sorted(counts.items(), key=lambda item: -item[1])[:15]:
        LOGGER.info("task=%s count=%s", task, count)

    connect_events = [e for e in events if "Connect" in e["task"]]
    for event in connect_events[:20]:
        payload = " ".join("%s=%s" % item for item in event["data"])
        delta = ""
        for name, value in event["data"]:
            if name.lower() == "status":
                delta = status_text(value)
        LOGGER.info("connect id=%s task=%s %s %s", event["id"], event["task"], payload, delta)

    if not connect_events:
        LOGGER.error("no connect events parsed")
        LOGGER.error("result: FAIL - provider produced no connect events")
        return 3
    LOGGER.info("result: OK - connect events=%s", len(connect_events))
    LOGGER.info("log=%s", LOG_PATH)
    return 0


if __name__ == "__main__":
    sys.exit(main())
