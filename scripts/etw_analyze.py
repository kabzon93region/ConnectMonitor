#!/usr/bin/env python3
"""Inspect a Winsock-AFD trace (ETL or tracerpt XML) and list connect records.

Usage: python scripts/etw_analyze.py <file.etl|file.xml>
Log:   %TEMP%\\connectmonitor-etw-analyze\\analyze-<timestamp>.log

An ETL is converted with tracerpt into XML next to the file. The output shows the event
id histogram and every connect record that could be tied to a process, using the same
normaliser the application is meant to use.
"""

import datetime
import logging
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

LOG_DIR = os.path.join(os.environ.get("TEMP", ROOT), "connectmonitor-etw-analyze")
os.makedirs(LOG_DIR, exist_ok=True)
LOG_PATH = os.path.join(
    LOG_DIR, "analyze-%s.log" % datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
)
LOGGER = logging.getLogger("analyze")
LOGGER.setLevel(logging.INFO)
FORMAT = logging.Formatter("[%(asctime)s] %(levelname)-5s %(message)s", "%H:%M:%S")
for handler in (
    logging.FileHandler(LOG_PATH, encoding="utf-8"),
    logging.StreamHandler(sys.stdout),
):
    handler.setFormatter(FORMAT)
    LOGGER.addHandler(handler)

import etw_events


def convert_etl(path):
    import subprocess

    xml = os.path.splitext(path)[0] + ".xml"
    LOGGER.info("convert %s -> %s (tracerpt, timeout 180s)", path, xml)
    completed = subprocess.run(
        ["tracerpt", path, "-of", "XML", "-o", xml, "-y"],
        capture_output=True,
        timeout=180,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    LOGGER.info("tracerpt rc=%s", completed.returncode)
    if completed.returncode != 0 or not os.path.exists(xml):
        raise SystemExit("tracerpt failed: %s" % completed.stderr.decode("oem", errors="replace")[:300])
    return xml


def main(argv):
    if not argv:
        LOGGER.error("usage: python scripts/etw_analyze.py <file.etl|file.xml>")
        return 2
    path = os.path.abspath(argv[0])
    LOGGER.info("start: analyze %s; log=%s", path, LOG_PATH)
    if not os.path.exists(path):
        LOGGER.error("file not found: %s", path)
        return 2
    if path.lower().endswith(".etl"):
        path = convert_etl(path)

    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        events = etw_events.parse_event_xml(handle.read())
    LOGGER.info("parsed events=%s", len(events))

    histogram = {}
    for event in events:
        key = "%s (%s)" % (event["id"], event["task"])
        histogram[key] = histogram.get(key, 0) + 1
    for key, count in sorted(histogram.items(), key=lambda item: -item[1])[:20]:
        LOGGER.info("  %-45s %s", key, count)

    normalizer = etw_events.ConnectNormalizer()
    records = []
    for event in events:
        record = normalizer.feed(event)
        if record:
            records.append(record)
    LOGGER.info("connect records=%s", len(records))
    for record in records[:50]:
        LOGGER.info(
            "  pid=%s addr=%s port=%s status=%s result=%s",
            record["pid"],
            record["address"],
            record["port"],
            record["status"],
            record["result"],
        )
    LOGGER.info("result: done; log=%s", LOG_PATH)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
