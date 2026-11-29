"""Collector loop tests with fake data sources - real threads, no GUI, no network."""

import os
import queue
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import ConnectMonitor as cm


def snapshot(*items):
    return [
        {"pid": pid, "ppid": ppid, "name": name, "exe": exe}
        for pid, ppid, name, exe in items
    ]


DEFAULT_SNAPSHOT = snapshot((100, 1, "demo.exe", r"C:\demo.exe"))


def connection(pid=100, remote="203.0.113.5", port=443, local="127.0.0.1:50000"):
    return {"pid": pid, "remote_ip": remote, "remote_port": port, "local": local}


class WorkerHarness:
    def __init__(self, include_children=False, **overrides):
        self.out = queue.Queue()
        self.commands = queue.Queue()
        self.stop = threading.Event()
        options = {
            "process_snapshot": lambda: DEFAULT_SNAPSHOT,
            "tcp_collector": lambda: [],
            "udp_collector": lambda: [],
            "dns_collector": lambda: [],
            "resolver": lambda _ip: None,
        }
        options.update(overrides)
        self.worker = cm.MonitorWorker(
            process_name="demo",
            interval=0.05,
            include_children=include_children,
            out_queue=self.out,
            command_queue=self.commands,
            stop_event=self.stop,
            **options,
        )
        self.worker.start()

    def collect(self, duration=0.35):
        messages = []
        deadline = time.monotonic() + duration
        while time.monotonic() < deadline:
            try:
                messages.append(self.out.get(timeout=0.02))
            except queue.Empty:
                continue
        return messages

    def finish(self, timeout=5.0):
        self.stop.set()
        self.worker.join(timeout=timeout)
        alive = self.worker.is_alive()
        tail = []
        while True:
            try:
                tail.append(self.out.get_nowait())
            except queue.Empty:
                break
        return alive, tail


def logs(messages, prefix=""):
    return [
        message.get("text", "")
        for message in messages
        if message.get("type") == "log" and message.get("text", "").startswith(prefix)
    ]


def stats(messages):
    return [message["data"] for message in messages if message.get("type") == "stats"]


class WorkerTests(unittest.TestCase):
    def test_tcp_observation_is_logged_once(self):
        harness = WorkerHarness(
            tcp_collector=lambda: [connection()],
            resolver=lambda ip: "example.test" if ip == "203.0.113.5" else None,
        )
        messages = harness.collect()
        alive, tail = harness.finish()
        messages += tail

        tcp_lines = logs(messages, "TCP")
        self.assertEqual(len(tcp_lines), 1, tcp_lines)
        self.assertIn("PID=100", tcp_lines[0])
        self.assertIn("127.0.0.1:50000 -> 203.0.113.5:443", tcp_lines[0])
        self.assertIn("example.test", tcp_lines[0])
        self.assertFalse(alive)
        self.assertTrue(any(message.get("type") == "stopped" for message in messages))
        self.assertEqual(stats(messages)[-1]["observations"], 1)

    def test_failing_collector_is_reported_and_loop_continues(self):
        calls = {"count": 0}

        def flaky_tcp():
            calls["count"] += 1
            if calls["count"] == 1:
                raise cm.CollectorError("netstat timed out after 5s")
            return []

        harness = WorkerHarness(tcp_collector=flaky_tcp)
        messages = harness.collect(0.4)
        harness.finish()

        errors = [message["text"] for message in messages if message.get("type") == "error"]
        self.assertTrue(any("netstat timed out" in text for text in errors), errors)
        later_stats = [item for item in stats(messages) if item["observations"] == 0]
        self.assertTrue(later_stats, "worker must keep cycling after a collector failure")

    def test_stop_is_responsive_with_long_interval(self):
        harness = WorkerHarness()
        harness.worker.interval = 5.0
        time.sleep(0.1)
        started = time.monotonic()
        alive, _tail = harness.finish(timeout=3.0)
        self.assertFalse(alive, "worker thread did not stop")
        self.assertLess(time.monotonic() - started, 2.0)

    def test_clear_command_resets_the_session(self):
        harness = WorkerHarness(tcp_collector=lambda: [connection()])
        first = harness.collect(0.25)
        self.assertEqual(stats(first)[-1]["observations"], 1)

        harness.commands.put("clear")
        after = harness.collect(0.35)
        harness.finish()

        self.assertTrue(any(message.get("type") == "cleared" for message in after))
        observations = [item["observations"] for item in stats(after)]
        self.assertIn(
            observations[0],
            (0, 1),
            "clear resets the counter; the same cycle may re-observe an active endpoint",
        )
        self.assertEqual(len(logs(after, "TCP")), 1, "a cleared session starts a new observation")

    def test_observation_limit_is_reported(self):
        def two_connections():
            return [
                connection(remote="203.0.113.5", port=443),
                connection(remote="203.0.113.6", port=443),
            ]

        with mock.patch.object(cm, "MAX_OBSERVATIONS", 1):
            harness = WorkerHarness(tcp_collector=two_connections)
            messages = harness.collect(0.35)
            harness.finish()

        self.assertEqual(len(logs(messages, "TCP")), 1)
        self.assertTrue(any("Observation limit reached" in text for text in logs(messages, "Observation")))

    def test_children_are_marked(self):
        entries = [{"name": "child.test", "type": "1", "data": "203.0.113.7"}]
        harness = WorkerHarness(
            include_children=True,
            process_snapshot=lambda: snapshot(
                (100, 1, "demo.exe", r"C:\demo.exe"),
                (200, 100, "helper.exe", r"C:\helper.exe"),
            ),
            tcp_collector=lambda: [connection(pid=200, remote="203.0.113.7")],
            dns_collector=lambda: entries,
        )
        messages = harness.collect(0.35)
        harness.finish()

        tcp_lines = logs(messages, "TCP")
        self.assertEqual(len(tcp_lines), 1, tcp_lines)
        self.assertIn("[child]", tcp_lines[0])

    def test_dns_baseline_and_manual_refresh(self):
        entries = [{"name": "a.test", "type": "1", "data": "203.0.113.5"}]
        harness = WorkerHarness(dns_collector=lambda: list(entries))
        first = harness.collect(0.25)

        self.assertTrue(any("DNS context" in text for text in logs(first, "DNS context")), logs(first, "DNS"))
        self.assertEqual(logs(first, "DNS  a.test"), [], "baseline entries must not be reported as new")

        entries.append({"name": "b.test", "type": "1", "data": "203.0.113.6"})
        harness.commands.put("dns")
        refreshed = harness.collect(0.3)
        harness.finish()

        new_lines = logs(refreshed, "DNS  b.test")
        self.assertEqual(len(new_lines), 1, logs(refreshed, "DNS"))
        self.assertIn("system cache", new_lines[0])

    def test_empty_snapshot_is_not_an_error(self):
        harness = WorkerHarness()
        messages = harness.collect(0.3)
        harness.finish()

        errors = [message for message in messages if message.get("type") == "error"]
        self.assertEqual(errors, [])
        self.assertTrue(stats(messages))
        self.assertEqual(stats(messages)[-1]["target"], 1)

    def test_tunnel_range_is_noted_once(self):
        harness = WorkerHarness(
            tcp_collector=lambda: [
                connection(remote="198.18.5.127", port=443, local="127.0.0.1:50001"),
                connection(remote="198.18.5.128", port=443, local="127.0.0.1:50002"),
            ]
        )
        messages = harness.collect(0.35)
        harness.finish()

        notes = [text for text in logs(messages) if "198.18.0.0/15" in text]
        self.assertEqual(len(notes), 1, notes)
        self.assertIn("virtual adapter", notes[0])

    def test_tunnel_addresses_skip_reverse_lookup(self):
        calls = []

        def resolver(address):
            calls.append(address)
            return None

        harness = WorkerHarness(
            tcp_collector=lambda: [connection(remote="198.18.5.127", port=443)],
            resolver=resolver,
        )
        harness.collect(0.35)
        harness.finish()

        self.assertEqual(calls, [], "tunnel addresses must not trigger PTR lookups")


class TunnelRangeTests(unittest.TestCase):
    def test_benchmark_block(self):
        self.assertTrue(cm.is_tunnel_address("198.18.0.1"))
        self.assertTrue(cm.is_tunnel_address("198.19.255.255"))

    def test_other_addresses(self):
        for address in ("8.8.8.8", "198.20.0.1", "192.168.1.1", "", "not-an-ip"):
            with self.subTest(address=address):
                self.assertFalse(cm.is_tunnel_address(address))


if __name__ == "__main__":
    unittest.main()
