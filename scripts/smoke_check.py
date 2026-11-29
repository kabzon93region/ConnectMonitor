#!/usr/bin/env python3
"""Live smoke check: runs the real worker for a few seconds and reports what it saw.

Usage: python scripts/smoke_check.py [process-filter] [seconds]
Log:   %TEMP%\\connectmonitor-smoke\\smoke-<timestamp>.log

Exit code 0 means the worker started, produced stats, reported no collector errors and
stopped on request. It is a smoke test, not a proof that a process had traffic.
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

    LOGGER.info("== STAGE 1/3: live UDP table ==")
    udp = cm.get_all_udp_endpoints()
    LOGGER.info("udp endpoints=%s sample=%s", len(udp), udp[:2])

    LOGGER.info("== STAGE 2/3: live DNS cache ==")
    entries = cm.get_dns_cache_entries()
    LOGGER.info("dns entries=%s sample=%s", len(entries), entries[:2])

    LOGGER.info("== STAGE 3/3: worker loop for %ss ==", seconds)
    out = queue.Queue()
    commands = queue.Queue()
    stop = threading.Event()
    worker = cm.MonitorWorker(filter_name, 1.0, True, out, commands, stop)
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
    tcp = [message["text"] for message in logs if message["text"].startswith("TCP")]
    udp_lines = [message["text"] for message in logs if message["text"].startswith("UDP")]
    dns_lines = [message["text"] for message in logs if message["text"].startswith("DNS")]

    for message in logs[:25]:
        LOGGER.info("log %s", message["text"])
    for message in errors:
        LOGGER.error("collector error: %s", message["text"])

    LOGGER.info(
        "seen: tcp=%s udp=%s dns=%s stats_errors=%s",
        len(tcp),
        len(udp_lines),
        len(dns_lines),
        len(errors),
    )
    LOGGER.info("stop_seconds=%.2f thread_alive=%s", stop_seconds, alive)
    LOGGER.info("last stats: %s", stats[-1] if stats else None)

    ok = bool(stats) and not errors and not alive and stop_seconds < 15
    LOGGER.info("result: %s, log=%s", "OK" if ok else "FAIL", LOG_PATH)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
