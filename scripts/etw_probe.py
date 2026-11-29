#!/usr/bin/env python3
"""Validation probe for the Windows ETW source of TCP connect events.

What it does (changes no system settings):
  1. opens a loopback TCP listener on a random port;
  2. starts a private trace session for Microsoft-Windows-Winsock-AFD;
  3. makes one successful loopback connect and one attempt to a closed port;
  4. stops the trace, finds the ETL file, converts it to XML and prints every
     connect event with its status code.

The session must run elevated. Every step prints the tool output, because a silent
"rc=0" is not evidence that the trace file was written.

Usage: python scripts/etw_probe.py
Log:   %TEMP%\\connectmonitor-etw-probe\\probe-<timestamp>.log
ETL:   <repo>\\logs\\trace-<timestamp>.etl (ignored by git)
Exit:  0 captured and parsed, 2 trace session unavailable, 3 no ETL or no events
"""

import datetime
import glob
import logging
import os
import socket
import subprocess
import sys
import time
import xml.etree.ElementTree as ElementTree

PROVIDER = "Microsoft-Windows-Winsock-AFD"
TRACE_NAME = "ConnectMonitorProbe"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_DIR = os.path.join(os.environ.get("TEMP", ROOT), "connectmonitor-etw-probe")
os.makedirs(LOG_DIR, exist_ok=True)


def pick_etl_dir():
    """The ETW writer may not resolve mapped or temporary drives, so try a plain path first."""
    candidates = [
        os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "connectmonitor-etw"),
        os.path.join(ROOT, "logs"),
    ]
    for path in candidates:
        try:
            os.makedirs(path, exist_ok=True)
            probe = os.path.join(path, ".write-test")
            with open(probe, "w", encoding="utf-8") as handle:
                handle.write("ok")
            os.remove(probe)
            return path
        except OSError:
            continue
    return candidates[-1]


ETL_DIR = pick_etl_dir()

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


def decode(raw):
    """Console tools answer in the OEM page, but an elevated shell can differ."""
    best = ""
    for encoding in ("oem", "cp866", "cp1251", "utf-8"):
        try:
            text = raw.decode(encoding)
        except (LookupError, UnicodeDecodeError):
            continue
        score = text.count("?") + text.count("\ufffd")
        if not best or score < best[0]:
            best = (score, text)
        if score == 0:
            break
    return best[1] if best else raw.decode("oem", errors="replace")


def run(args, timeout, name, echo=True):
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
    out = decode(completed.stdout)
    err = decode(completed.stderr)
    LOGGER.info("%s rc=%s", name, completed.returncode)
    if echo:
        for line in (out + err).splitlines():
            if line.strip():
                LOGGER.info("  | %s", line.strip()[:200])
    return completed.returncode, out, err


def status_text(raw):
    try:
        value = int(str(raw), 0) & 0xFFFFFFFF
    except ValueError:
        return "status=%s" % raw
    return "status=0x%08X (%s)" % (value, NTSTATUS.get(value, "unknown"))


def parse_events(xml_path):
    root = ElementTree.parse(xml_path).getroot()
    events = []
    for event in root.iter("Event"):
        system = event.find("System")
        if system is None:
            continue
        payload = []
        data_root = event.find("EventData")
        if data_root is not None:
            for data in data_root.findall("Data"):
                payload.append((data.get("Name") or "?", (data.text or "").strip()))
        events.append(
            {
                "task": system.findtext("Task") or "",
                "id": system.findtext("EventID") or "?",
                "data": payload,
            }
        )
    return events


def find_etl(preferred, wait_seconds=8.0):
    """The file can appear late; check the obvious places before giving up."""
    deadline = time.monotonic() + wait_seconds
    while True:
        candidates = [preferred]
        candidates += sorted(glob.glob(os.path.join(ETL_DIR, "*.etl")))
        candidates += sorted(glob.glob(os.path.join(ROOT, "logs", "*.etl")))
        candidates += sorted(glob.glob(os.path.join(LOG_DIR, "*.etl")))
        candidates += sorted(glob.glob(os.path.join(os.environ.get("TEMP", ""), "*.etl")))
        candidates += sorted(
            glob.glob(os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "System32", "LogFiles", "*.etl"))
        )
        for path in candidates:
            if path and os.path.exists(path) and os.path.getsize(path) > 0:
                return path
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.5)


def main():
    LOGGER.info("start: probe of %s; log=%s", PROVIDER, LOG_PATH)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]

    closed_probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    closed_probe.bind(("127.0.0.1", 0))
    closed_port = closed_probe.getsockname()[1]
    closed_probe.close()

    LOGGER.info(
        "== STAGE 1/4: listener on 127.0.0.1:%s, closed port %s ==", port, closed_port
    )

    etl = os.path.join(ETL_DIR, "trace-%s.etl" % STAMP)
    LOGGER.info("== STAGE 2/4: trace session ==")
    run(["logman", "stop", TRACE_NAME, "-ets"], 20, "logman stop (cleanup)", echo=False)
    run(["logman", "delete", TRACE_NAME], 20, "logman delete (cleanup)", echo=False)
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
            "-ft",
            "1",
        ],
        30,
        "logman create",
    )
    if code != 0:
        LOGGER.error("trace session not created: %s", (err or "").strip()[:400])
        LOGGER.error("result: FAIL - cannot create a trace session")
        listener.close()
        return 2
    run(["logman", "query", TRACE_NAME], 20, "logman query (config)")
    code, _out, err = run(["logman", "start", TRACE_NAME], 30, "logman start")
    if code != 0:
        LOGGER.error("trace not started: %s", (err or "").strip()[:400])
        run(["logman", "delete", TRACE_NAME], 20, "logman delete")
        listener.close()
        return 2
    run(["logman", "query", TRACE_NAME, "-ets"], 20, "logman query (running)")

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
    refused = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        refused.settimeout(1.0)
        refused.connect(("127.0.0.1", closed_port))
        LOGGER.warning("connect to closed port %s unexpectedly succeeded", closed_port)
    except ConnectionRefusedError:
        LOGGER.info("connect to closed port %s refused as expected", closed_port)
    except OSError as exc:
        LOGGER.warning("connect to closed port %s failed with %s", closed_port, exc)
    finally:
        refused.close()
    time.sleep(0.9)

    LOGGER.info("== STAGE 4/4: stop trace and parse ==")
    run(["logman", "query", TRACE_NAME, "-ets"], 20, "logman query (before stop)")
    run(["logman", "stop", TRACE_NAME, "-ets"], 30, "logman stop")
    listener.close()

    found = find_etl(etl)
    if found is None:
        LOGGER.error("no ETL file found; expected %s", etl)
        LOGGER.error("result: FAIL - trace produced no file")
        run(["logman", "delete", TRACE_NAME], 20, "logman delete")
        return 3
    LOGGER.info("etl=%s bytes=%s", found, os.path.getsize(found))
    xml = os.path.splitext(found)[0] + ".xml"
    code, _out, err = run(["tracerpt", found, "-of", "XML", "-o", xml, "-y"], 120, "tracerpt")
    if code != 0 or not os.path.exists(xml):
        LOGGER.error("tracerpt failed: %s", (err or "").strip()[:400])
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
        status = ""
        for name, value in event["data"]:
            if name.lower() == "status":
                status = status_text(value)
        LOGGER.info("connect id=%s task=%s %s %s", event["id"], event["task"], payload, status)

    run(["logman", "delete", TRACE_NAME], 20, "logman delete")
    if not connect_events:
        LOGGER.error("no connect events parsed")
        LOGGER.error("result: FAIL - provider produced no connect events")
        return 3
    LOGGER.info("result: OK - connect events=%s", len(connect_events))
    LOGGER.info("log=%s", LOG_PATH)
    return 0


if __name__ == "__main__":
    sys.exit(main())
