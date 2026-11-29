#!/usr/bin/env python3
"""Stream Winsock-AFD connect events for a few seconds and print the records.

Usage: python scripts/etw_stream.py [seconds]
Log:   %TEMP%\\connectmonitor-etw-stream\\stream-<timestamp>.log

This is the live counterpart of scripts/etw_analyze.py: the same normaliser reads events
straight from ETW. The session must run elevated. When Windows refuses the session, the
script reports the Win32 code and exits with 2 instead of showing an empty result.
"""

import datetime
import logging
import os
import queue
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

LOG_DIR = os.path.join(os.environ.get("TEMP", ROOT), "connectmonitor-etw-stream")
os.makedirs(LOG_DIR, exist_ok=True)
LOG_PATH = os.path.join(
    LOG_DIR, "stream-%s.log" % datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
)
LOGGER = logging.getLogger("stream")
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

PROVIDER = "Microsoft-Windows-Winsock-AFD"
PROVIDER_GUID = "e53c6823-7bb8-44bb-90dc-3f86090d48a6"
SESSION = "ConnectMonitorStream"


def main(argv):
    try:
        seconds = float(argv[0]) if argv else 6.0
    except ValueError:
        seconds = 6.0
    LOGGER.info("start: stream %s for %ss; log=%s", PROVIDER, seconds, LOG_PATH)

    problems = etw_live.check_layout()
    if problems:
        LOGGER.error("structure layout mismatch: %s", problems)
        LOGGER.error("result: FAIL - unsupported Windows build layout")
        return 3

    events = queue.Queue()
    try:
        trace = etw_live.LiveTrace(SESSION, PROVIDER_GUID, level=5)
        trace.start(lambda event: events.put(event))
    except etw_live.EtwError as exc:
        LOGGER.error("trace unavailable: %s (code %s)", exc, exc.code)
        if exc.code == etw_live.ERROR_ACCESS_DENIED:
            LOGGER.error("run this script in an elevated console")
        LOGGER.error("result: FAIL - no trace session")
        return 2

    worker = threading.Thread(target=_guarded_process, args=(trace,), daemon=True)
    worker.start()
    LOGGER.info("trace started; collecting")

    collected = []
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            collected.append(events.get(timeout=0.1))
        except queue.Empty:
            continue
    trace.stop()
    worker.join(timeout=10)
    while True:
        try:
            collected.append(events.get_nowait())
        except queue.Empty:
            break

    normalizer = etw_events.ConnectNormalizer()
    records = []
    for event in collected:
        record = normalizer.feed(event)
        if record:
            records.append(record)
    LOGGER.info("events=%s connect records=%s", len(collected), len(records))
    histogram = {}
    for event in collected:
        histogram[event["id"]] = histogram.get(event["id"], 0) + 1
    for event_id, count in sorted(histogram.items(), key=lambda item: -item[1])[:12]:
        LOGGER.info("  id=%s count=%s", event_id, count)
    for record in records[:40]:
        LOGGER.info(
            "  pid=%s addr=%s port=%s status=%s result=%s",
            record["pid"],
            record["address"],
            record["port"],
            record["status"],
            record["result"],
        )
    LOGGER.info("result: %s; log=%s", "OK" if collected else "EMPTY", LOG_PATH)
    return 0


def _guarded_process(trace):
    try:
        trace.process()
    except etw_live.EtwError as exc:
        LOGGER.error("ProcessTrace stopped: %s (code %s)", exc, exc.code)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
