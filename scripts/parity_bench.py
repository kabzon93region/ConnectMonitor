#!/usr/bin/env python3
"""Python side of the journal benchmark.

Feeds the same synthetic workload as the C# benchmark through the Python app's
own event handlers: 7 000 confirmed connect failures and 3 000 requested names.
The measured number is the time from one parsed observation to one emitted line
(dedupe, formatting, queue put), not the kernel trace.

Usage: python scripts/parity_bench.py --out <file.json> [--repeats 3] [--forced-limit 500]
Log:   %TEMP%\\connectmonitor-parity\\bench-<timestamp>.log
Exit:  0 the report is written, 2 a step failed.
"""

import argparse
import datetime
import json
import logging
import os
import queue
import statistics
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

LOG_DIR = os.path.join(os.environ.get("TEMP", ROOT), "connectmonitor-parity")
os.makedirs(LOG_DIR, exist_ok=True)
LOG_PATH = os.path.join(
    LOG_DIR, "bench-%s.log" % datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
)
LOGGER = logging.getLogger("parity-bench")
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

PID = 4242
CONNECT_CASES = 7000
DNS_CASES = 3000
CONNECT_EVENT = 1017


def build_worker():
    """A worker that is never started: only its event handlers are used."""
    worker = cm.MonitorWorker(
        "parity",
        0.5,
        True,
        queue.Queue(),
        queue.Queue(),
        threading.Event(),
    )
    worker.target_pids = {PID}
    worker.tracked_pids = {PID}
    return worker


def connect_events():
    """Creation event plus one connect event per case, alternating two failure codes."""
    for index in range(CONNECT_CASES):
        endpoint = "0x%X" % (0x100000 + index)
        yield {"id": etw_events.EVENT_CREATE, "data": {"Endpoint": endpoint, "ProcessId": str(PID)}}
        status = 0xC0000236 if index % 2 == 0 else 0xC00000B5
        yield {
            "id": CONNECT_EVENT,
            "data": {
                "Endpoint": endpoint,
                "Status": str(status),
                "Address": "127.0.0.1",
                "AddressLen": "16",
                "Port": str(1000 + index),
            },
        }


def dns_events():
    for index in range(DNS_CASES):
        yield {
            "id": 3006,
            "data": {
                "ProcessId": str(PID),
                "QueryName": "host-%s.example.test" % index,
                "QueryType": "1",
            },
        }


def measure(repeat):
    worker = build_worker()
    latencies = []
    lines = {"warn": 0, "target": 0}
    out = worker.out_queue
    watch = time.perf_counter()
    cpu_before = time.process_time()
    rss_before = current_rss()

    events = connect_events()
    for event in events:
        started = time.perf_counter()
        worker._on_event(event)
        if event["id"] != etw_events.EVENT_CREATE:
            latencies.append((time.perf_counter() - started) * 1000.0)

    for event in dns_events():
        started = time.perf_counter()
        worker._on_dns_event(worker._dns.feed(event))
        latencies.append((time.perf_counter() - started) * 1000.0)

    watch = (time.perf_counter() - watch) * 1000.0
    cpu = (time.process_time() - cpu_before) * 1000.0
    rss_after = current_rss()
    if rss_after is None or rss_before is None:
        memory = None
        LOGGER.warning("repeat %s: memory is not measured (the working set of this process is not readable)", repeat + 1)
    else:
        memory = (rss_after - rss_before) / (1024.0 * 1024.0)

    while True:
        try:
            message = out.get_nowait()
        except queue.Empty:
            break
        if message.get("type") == "log":
            lines[message.get("kind", "")] = lines.get(message.get("kind", ""), 0) + 1

    total = sum(lines.values())
    LOGGER.info(
        "repeat %s: lines=%s (warn=%s, target=%s), wall=%.1f ms, cpu=%.1f ms, p50=%.3f ms, p95=%.3f ms",
        repeat + 1,
        total,
        lines.get("warn", 0),
        lines.get("target", 0),
        watch,
        cpu,
        percentile(latencies, 0.50),
        percentile(latencies, 0.95),
    )
    return {
        "repeat": repeat,
        "lines": total,
        "p50_ms": percentile(latencies, 0.50),
        "p95_ms": percentile(latencies, 0.95),
        "cpu_ms": cpu,
        "memory_mb": memory,
    }


def current_rss():
    """Working set of this process, or None when it is not readable."""
    try:
        import psutil

        return psutil.Process().memory_info().rss
    except Exception as exc:  # noqa: BLE001 - reported as "not measured", not as zero
        LOGGER.warning("the working set is not readable: %s", exc)
        return None


def percentile(values, share):
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round(share * len(ordered))) - 1))
    return ordered[index]


def forced_dedupe_keys(limit):
    """Fill the repeat map past its cap and prune it, as the collect cycle does."""
    worker = build_worker()
    for event in connect_events():
        worker._on_event(event)
    before = len(worker.event_seen)
    worker._prune_dedupe(worker.event_seen, cm.EVENT_DEDUPE_SECONDS * 2)
    after = len(worker.event_seen)
    LOGGER.info(
        "dedupe map: before prune=%s, after prune=%s, cap=%s, forced limit=%s",
        before,
        after,
        cm.MAX_DEDUPE_KEYS,
        limit,
    )
    return after


def main():
    parser = argparse.ArgumentParser(description="Python side of the journal benchmark")
    parser.add_argument("--out", required=True)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--forced-limit", type=int, default=500)
    options = parser.parse_args()

    LOGGER.info("start: journal benchmark, python=%s, repeats=%s, log=%s", sys.version.split()[0], options.repeats, LOG_PATH)

    samples = [measure(repeat) for repeat in range(options.repeats)]
    keys = forced_dedupe_keys(options.forced_limit)

    report = {
        "python": sys.version.split()[0],
        "samples": samples,
        "forced_dedupe_keys": keys,
        "notes": "the Python journal cap lives in the Tk text widget (MAX_LOG_LINES); it is not reachable headless",
        "median_lines": statistics.median([sample["lines"] for sample in samples]),
    }
    with open(options.out, "w", encoding="utf-8") as handle:
        json.dump(report, handle, ensure_ascii=True, indent=1)

    LOGGER.info("result: OK, report=%s, log=%s", options.out, LOG_PATH)
    return 0


if __name__ == "__main__":
    sys.exit(main())
