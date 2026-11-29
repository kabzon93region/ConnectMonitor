#!/usr/bin/env python3
"""Live smoke check: runs the real snapshot and worker for a few seconds.

Usage: python scripts/smoke_check.py [process-filter] [seconds]
Log:   %TEMP%\\connectmonitor-smoke\\smoke-<timestamp>.log

Exit code 0 means the snapshot worked, the worker produced stats, reported no collector
errors and stopped on request. It is a smoke test, not proof that a process had traffic.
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

LOG_DIR = os.path.join(os.environ.get("TEMP", ROOT), "connectmonitor-smoke")
os.makedirs(LOG_DIR, exist_ok=True)
LOG_PATH = os.path.join(
    LOG_DIR, "smoke-%s.log" % datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
)
LOGGER = logging.getLogger("smoke")
LOGGER.setLevel(logging.INFO)
FORMAT = logging.Formatter("[%(asctime)s] %(levelname)-5s %(message)s", "%H:%M:%S")
for handler in (
    logging.FileHandler(LOG_PATH, encoding="utf-8"),
    logging.StreamHandler(sys.stdout),
):
    handler.setFormatter(FORMAT)
    LOGGER.addHandler(handler)

import ConnectMonitor as cm


def main(argv):
    filter_name = argv[0] if argv else "python"
    try:
        seconds = float(argv[1]) if len(argv) > 1 else 6.0
    except ValueError:
        seconds = 6.0
    LOGGER.info(
        "start: filter=%r seconds=%s admin=%s log=%s",
        filter_name,
        seconds,
        cm.is_admin(),
        LOG_PATH,
    )

    LOGGER.info("== STAGE 1/2: live TCP snapshot ==")
    rows = cm.get_all_tcp_connections()
    LOGGER.info("tcp rows=%s sample=%s", len(rows), rows[:2])
    by_state = {}
    for row in rows:
        by_state[row["state"]] = by_state.get(row["state"], 0) + 1
    LOGGER.info("states=%s", by_state)

    LOGGER.info("== STAGE 2/2: worker loop for %ss ==", seconds)
    out = queue.Queue()
    commands = queue.Queue()
    stop = threading.Event()

    def make_event_source():
        import etw_live

        return etw_live.LiveTrace(cm.EVENT_SESSION_NAME, cm.EVENT_PROVIDER_GUID, level=5)

    worker = cm.MonitorWorker(
        filter_name, 1.0, True, out, commands, stop, event_source_factory=make_event_source
    )
    worker.start()

    messages = []
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            messages.append(out.get(timeout=0.1))
        except queue.Empty:
            continue
    LOGGER.info("stop requested after %ss", seconds)
    stop.set()
    stopped_at = time.monotonic()
    worker.join(timeout=15)
    stop_seconds = time.monotonic() - stopped_at
    alive = worker.is_alive()
    while True:
        try:
            messages.append(out.get_nowait())
        except queue.Empty:
            break

    logs = [message for message in messages if message.get("type") == "log"]
    errors = [message for message in messages if message.get("type") == "error"]
    stats = [message["data"] for message in messages if message.get("type") == "stats"]
    tcp_lines = [message["text"] for message in logs if message["text"].startswith("TCP")]
    event_status = [
        message["text"]
        for message in logs
        if "Connection events" in message["text"]
    ]

    for message in logs[:25]:
        LOGGER.info("log %s", message["text"])
    for message in errors:
        LOGGER.error("collector error: %s", message["text"])

    LOGGER.info("seen: tcp_lines=%s stats=%s errors=%s", len(tcp_lines), len(stats), len(errors))
    LOGGER.info("event source: %s", event_status or "no status message")
    LOGGER.info("stop_seconds=%.2f thread_alive=%s", stop_seconds, alive)
    LOGGER.info("last stats: %s", stats[-1] if stats else None)

    ok = bool(stats) and not errors and not alive and stop_seconds < 15
    LOGGER.info("result: %s, log=%s", "OK" if ok else "FAIL", LOG_PATH)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
