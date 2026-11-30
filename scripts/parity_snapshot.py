#!/usr/bin/env python3
"""Python side of the C#/Python parity comparison.

Reads the same machine tables the Python app reads and writes a small JSON
report: the reportable TCP rows of the requested pids, their UDP endpoints,
their process names, the process-selection result for one needle and the
status -> label mapping used for connect events. The C# checker builds the
same fixture, runs its own sources and compares the two reports.

Usage: python scripts/parity_snapshot.py --out <file.json>
           [--tcp-pid N] [--udp-pid N] [--process-pid N] [--needle TEXT]
Log:   %TEMP%\\connectmonitor-parity\\snapshot-<timestamp>.log
Exit:  0 the report is written, 2 a source failed.
"""

import argparse
import datetime
import json
import logging
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

LOG_DIR = os.path.join(os.environ.get("TEMP", ROOT), "connectmonitor-parity")
os.makedirs(LOG_DIR, exist_ok=True)
LOG_PATH = os.path.join(
    LOG_DIR, "snapshot-%s.log" % datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
)
LOGGER = logging.getLogger("parity-snapshot")
LOGGER.setLevel(logging.INFO)
FORMAT = logging.Formatter("[%(asctime)s] %(levelname)-5s %(message)s", "%H:%M:%S")
for handler in (
    logging.FileHandler(LOG_PATH, encoding="utf-8"),
    logging.StreamHandler(sys.stdout),
):
    handler.setFormatter(FORMAT)
    LOGGER.addHandler(handler)

import ConnectMonitor as cm
import etw_events

REPORTABLE_STATES = {"ESTABLISHED", "SYN_SENT"}

# Status values the parity run compares: success, refusal, timeout, the three
# "unreachable" codes, reset, a pending status and one unknown value.
SAMPLE_STATUSES = [
    0x00000000,
    0xC0000236,
    0xC00000B5,
    0xC000023C,
    0xC000023D,
    0xC000013C,
    0xC000020D,
    0x00000103,
    0xDEADBEEF,
]


def tcp_rows(pids):
    """Reportable TCP rows of the given pids, normalised for the comparison."""
    wanted = set(pids)
    rows = set()
    for row in cm.get_all_tcp_connections():
        if row["pid"] not in wanted:
            continue
        if row["state"] not in REPORTABLE_STATES:
            continue
        rows.add(
            "%s|%s|%s:%s|%s"
            % (row["pid"], row["local"], row["remote_ip"], row["remote_port"], row["state"])
        )
    return sorted(rows)


def udp_rows(pids):
    """UDP endpoints of the given pids, normalised for the comparison."""
    wanted = set(pids)
    rows = set()
    for row in cm.get_all_udp_endpoints():
        if row["pid"] not in wanted:
            continue
        rows.add("%s|%s:%s" % (row["pid"], row["local_addr"], row["local_port"]))
    return sorted(rows)


def process_names(pids):
    """Name per requested pid, or an empty string when the pid is gone."""
    wanted = set(pids)
    found = {}
    for row in cm.collect_process_snapshot():
        if row["pid"] in wanted and row["pid"] not in found:
            found[row["pid"]] = row["name"]
    return {str(pid): found.get(pid, "") for pid in sorted(wanted)}


def selection(needle):
    """Pids the Python filter selects for the needle, plus the tracked set.

    This script itself is started by the checker, so it is a descendant of the
    selected process at the moment of the read. Its own subtree is removed from
    the tracked set: otherwise the answer depends on who is asking, and the C#
    side would have to guess that the reader was not there.
    """
    rows = cm.collect_process_snapshot()
    selected = sorted(cm.find_pids_by_name(needle, rows))
    own = {os.getpid()} | set(cm.collect_children([os.getpid()], rows))
    tracked = sorted((cm.collect_children(selected, rows) | set(selected)) - own)
    LOGGER.info("own subtree excluded from the tracked set: %s", sorted(own))
    return {"selected": selected, "tracked": tracked}


def event_labels():
    """Status -> label mapping of the Python resolver, for the fixed sample list."""
    labels = []
    for status in SAMPLE_STATUSES:
        normalizer = etw_events.ConnectNormalizer()
        normalizer.feed({"id": etw_events.EVENT_CREATE, "data": {"Endpoint": "0x1", "ProcessId": "4242"}})
        record = normalizer.feed(
            {
                "id": 1017,
                "data": {
                    "Endpoint": "0x1",
                    "Status": str(status),
                    "Address": "127.0.0.1",
                    "AddressLen": "16",
                    "Port": "443",
                },
            }
        )
        labels.append(
            {
                "status": status,
                "record": None
                if record is None
                else {
                    "pid": record["pid"],
                    "address": record["address"],
                    "port": record["port"],
                    "result": record["result"],
                },
            }
        )
    return labels


def main():
    parser = argparse.ArgumentParser(description="Python side of the parity comparison")
    parser.add_argument("--out", required=True)
    parser.add_argument("--tcp-pid", action="append", type=int, default=[])
    parser.add_argument("--udp-pid", action="append", type=int, default=[])
    parser.add_argument("--process-pid", action="append", type=int, default=[])
    parser.add_argument("--needle", default="")
    options = parser.parse_args()

    LOGGER.info("start: parity snapshot, python=%s, out=%s, log=%s", sys.version.split()[0], options.out, LOG_PATH)

    pids = sorted(set(options.tcp_pid) | set(options.udp_pid) | set(options.process_pid))
    report = {"python": sys.version.split()[0], "pids": pids}

    try:
        report["tcp"] = tcp_rows(options.tcp_pid)
        LOGGER.info("tcp rows: %s", len(report["tcp"]))
        report["udp"] = udp_rows(options.udp_pid)
        LOGGER.info("udp rows: %s", len(report["udp"]))
    except cm.CollectorError as exc:
        LOGGER.error("a snapshot source failed: %s", exc)
        return 2

    report["processes"] = process_names(options.process_pid)
    LOGGER.info("process names: %s", report["processes"])

    if options.needle:
        report["selection"] = selection(options.needle)
        LOGGER.info("selection: %s", report["selection"])

    report["events"] = event_labels()
    LOGGER.info("event labels: %s", [item["record"]["result"] if item["record"] else None for item in report["events"]])

    with open(options.out, "w", encoding="utf-8") as handle:
        json.dump(report, handle, ensure_ascii=True, indent=1)

    LOGGER.info("result: OK, report=%s, log=%s", options.out, LOG_PATH)
    return 0


if __name__ == "__main__":
    sys.exit(main())
