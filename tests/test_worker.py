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


def connection(pid=100, remote="203.0.113.5", port=443, local="127.0.0.1:50000", state="ESTABLISHED"):
    return {
        "pid": pid,
        "state": state,
        "remote_ip": remote,
        "remote_port": port,
        "local": local,
    }


class WorkerHarness:
    def __init__(self, include_children=False, **overrides):
        self.out = queue.Queue()
        self.commands = queue.Queue()
        self.stop = threading.Event()
        options = {
            "process_snapshot": lambda: DEFAULT_SNAPSHOT,
            "tcp_collector": lambda: [],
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
    def test_connected_socket_is_logged_once(self):
        harness = WorkerHarness(tcp_collector=lambda: [connection()])
        messages = harness.collect()
        alive, tail = harness.finish()
        messages += tail

        tcp_lines = logs(messages, "TCP")
        self.assertEqual(len(tcp_lines), 1, tcp_lines)
        self.assertIn("PID=100", tcp_lines[0])
        self.assertIn("-> 203.0.113.5:443  (local 127.0.0.1:50000)", tcp_lines[0])
        self.assertIn("connected", tcp_lines[0])
        self.assertFalse(alive)
        self.assertTrue(any(message.get("type") == "stopped" for message in messages))
        self.assertEqual(stats(messages)[-1]["sockets"], 1)

    def test_attempt_then_connected_is_reported(self):
        state = {"value": "SYN_SENT"}

        def collector():
            return [connection(state=state["value"])]

        harness = WorkerHarness(tcp_collector=collector)
        first = harness.collect(0.2)
        state["value"] = "ESTABLISHED"
        second = harness.collect(0.3)
        harness.finish()

        first_lines = logs(first, "TCP")
        self.assertEqual(len(first_lines), 1, first_lines)
        self.assertIn("attempting", first_lines[0])

        updated = logs(second, "TCP")
        self.assertEqual(len(updated), 1, updated)
        self.assertIn("connected", updated[0])
        self.assertIn("was attempting", updated[0])

    def test_closed_states_are_not_logged(self):
        harness = WorkerHarness(
            tcp_collector=lambda: [
                connection(state="CLOSE_WAIT"),
                connection(state="LISTENING", remote="0.0.0.0", port=0, local="0.0.0.0:135"),
            ]
        )
        messages = harness.collect(0.3)
        harness.finish()

        self.assertEqual(logs(messages, "TCP"), [])
        self.assertTrue(stats(messages))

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
        self.assertTrue(stats(messages), "worker must keep cycling after a collector failure")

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
        self.assertEqual(stats(first)[-1]["sockets"], 1)

        harness.commands.put("clear")
        after = harness.collect(0.35)
        harness.finish()

        self.assertTrue(any(message.get("type") == "cleared" for message in after))
        self.assertEqual(stats(after)[-1]["sockets"], 1, "an active socket is seen again after clear")
        self.assertEqual(len(logs(after, "TCP")), 1)

    def test_socket_limit_is_reported(self):
        def two_sockets():
            return [
                connection(remote="203.0.113.5", port=443),
                connection(remote="203.0.113.6", port=443),
            ]

        with mock.patch.object(cm, "MAX_SOCKETS", 1):
            harness = WorkerHarness(tcp_collector=two_sockets)
            messages = harness.collect(0.35)
            harness.finish()

        self.assertEqual(len(logs(messages, "TCP")), 1)
        self.assertTrue(any("Socket limit reached" in text for text in logs(messages, "Socket")))

    def test_children_are_marked(self):
        harness = WorkerHarness(
            include_children=True,
            process_snapshot=lambda: snapshot(
                (100, 1, "demo.exe", r"C:\demo.exe"),
                (200, 100, "helper.exe", r"C:\helper.exe"),
            ),
            tcp_collector=lambda: [connection(pid=200, remote="203.0.113.7")],
        )
        messages = harness.collect(0.35)
        harness.finish()

        tcp_lines = logs(messages, "TCP")
        self.assertEqual(len(tcp_lines), 1, tcp_lines)
        self.assertIn("[child]", tcp_lines[0])

    def test_child_filter_off_excludes_children(self):
        harness = WorkerHarness(
            include_children=False,
            process_snapshot=lambda: snapshot(
                (100, 1, "demo.exe", r"C:\demo.exe"),
                (200, 100, "helper.exe", r"C:\helper.exe"),
            ),
            tcp_collector=lambda: [connection(pid=200, remote="203.0.113.7")],
        )
        messages = harness.collect(0.3)
        harness.finish()

        self.assertEqual(logs(messages, "TCP"), [])

    def test_empty_snapshot_is_not_an_error(self):
        harness = WorkerHarness()
        messages = harness.collect(0.3)
        harness.finish()

        errors = [message for message in messages if message.get("type") == "error"]
        self.assertEqual(errors, [])
        self.assertEqual(stats(messages)[-1]["target"], 1)

    def test_disappeared_socket_is_not_reported_as_failure(self):
        state = {"open": True}

        def collector():
            if not state["open"]:
                return []
            return [connection()]

        harness = WorkerHarness(tcp_collector=collector)
        first = harness.collect(0.2)
        state["open"] = False
        second = harness.collect(0.3)
        harness.finish()

        self.assertEqual(len(logs(first, "TCP")), 1)
        self.assertEqual(logs(second, "TCP"), [], "closing a socket is not a new fact")
        self.assertEqual(stats(second)[-1]["active"], 0)
        self.assertEqual(stats(second)[-1]["sockets"], 1, "the journal keeps what was observed")

    def test_two_processes_to_same_peer_are_distinguished(self):
        harness = WorkerHarness(
            process_snapshot=lambda: snapshot(
                (100, 1, "demo.exe", r"C:\demo.exe"),
                (101, 1, "demo.exe", r"C:\demo.exe"),
            ),
            tcp_collector=lambda: [
                connection(pid=100, local="127.0.0.1:50001"),
                connection(pid=101, local="127.0.0.1:50002"),
            ],
        )
        messages = harness.collect(0.3)
        harness.finish()

        tcp_lines = logs(messages, "TCP")
        self.assertEqual(len(tcp_lines), 2, tcp_lines)
        self.assertIn("PID=100", "\n".join(tcp_lines))
        self.assertIn("PID=101", "\n".join(tcp_lines))

    def test_reconnect_with_new_local_port_is_a_new_line(self):
        state = {"local": "127.0.0.1:50001"}

        def collector():
            return [connection(local=state["local"])]

        harness = WorkerHarness(tcp_collector=collector)
        first = harness.collect(0.2)
        state["local"] = "127.0.0.1:50002"
        second = harness.collect(0.3)
        harness.finish()

        self.assertEqual(len(logs(first, "TCP")), 1)
        self.assertEqual(len(logs(second, "TCP")), 1, "a new socket is a new observation")
        self.assertIn("50002", logs(second, "TCP")[0])


if __name__ == "__main__":
    unittest.main()
