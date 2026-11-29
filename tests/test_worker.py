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
            "udp_collector": lambda: [],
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


class FakeEventSource:
    def __init__(self):
        self.callback = None
        self.stopped = False

    def start(self, callback):
        self.callback = callback

    def emit(self, events):
        for event in events:
            self.callback(event)

    def stop(self):
        self.stopped = True


class BrokenEventSource:
    def start(self, callback):
        error = RuntimeError("access denied")
        error.code = 5
        raise error

    def stop(self):
        pass


def create_event(pid=100, endpoint="0x1"):
    return {"id": 1000, "data": {"ProcessId": str(pid), "Endpoint": endpoint}}


def connect_event(endpoint="0x1", status="0", address="203.0.113.5", port="443"):
    return {
        "id": 1018,
        "data": {"Endpoint": endpoint, "Status": status, "Address": address, "Port": port},
    }


class EventSourceTests(unittest.TestCase):
    def setUp(self):
        self.source = FakeEventSource()
        self.harness = WorkerHarness(event_source_factory=lambda: self.source)
        self.harness.collect(0.15)

    def tearDown(self):
        self.harness.finish()

    def test_refused_attempt_is_logged(self):
        self.source.emit([create_event(), connect_event(status="-1073741258")])
        messages = self.harness.collect(0.25)

        warn = [message["text"] for message in messages if message.get("kind") == "warn"]
        self.assertEqual(len(warn), 1, warn)
        self.assertIn("refused", warn[0])
        self.assertIn("-> 203.0.113.5:443", warn[0])
        self.assertIn("PID=100", warn[0])

    def test_connected_event_is_not_duplicated(self):
        self.source.emit([create_event(), connect_event(status="0")])
        messages = self.harness.collect(0.25)

        self.assertEqual([m for m in messages if m.get("kind") == "warn"], [])

    def test_event_of_untracked_process_is_ignored(self):
        self.source.emit([create_event(pid=999), connect_event(status="-1073741258")])
        messages = self.harness.collect(0.25)

        self.assertEqual([m for m in messages if m.get("kind") == "warn"], [])

    def test_timeout_is_reported(self):
        self.source.emit([create_event(), connect_event(status="-1073741643")])
        messages = self.harness.collect(0.25)

        warn = [m["text"] for m in messages if m.get("kind") == "warn"]
        self.assertEqual(len(warn), 1, warn)
        self.assertIn("timed out", warn[0])


class TargetEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.source = FakeEventSource()
        self.connections = []
        self.harness = WorkerHarness(
            tcp_collector=lambda: list(self.connections),
            event_source_factory=lambda: self.source,
        )
        self.harness.collect(0.15)

    def tearDown(self):
        self.harness.finish()

    def test_dns_query_of_selected_process_is_a_target_line(self):
        self.source.emit(
            [
                {
                    "id": 3006,
                    "pid": 100,
                    "data": {"QueryName": "api.example.test", "QueryType": "1"},
                }
            ]
        )
        messages = self.harness.collect(0.25)

        target = [m["text"] for m in messages if m.get("kind") == "target"]
        self.assertEqual(len(target), 1, target)
        self.assertIn("TARGET  PID=100  api.example.test", target[0])
        self.assertIn("DNS query made by this process", target[0])

    def test_dns_query_of_other_process_is_ignored(self):
        self.source.emit(
            [
                {
                    "id": 3006,
                    "pid": 999,
                    "data": {"QueryName": "other.example.test", "QueryType": "1"},
                }
            ]
        )
        messages = self.harness.collect(0.25)

        self.assertEqual([m for m in messages if m.get("kind") == "target"], [])

    def test_resolved_name_prefixes_the_connection(self):
        self.source.emit(
            [
                {
                    "id": 3008,
                    "pid": 100,
                    "data": {"QueryName": "api.example.test", "QueryResults": "203.0.113.5"},
                }
            ]
        )
        self.connections.append(connection(remote="203.0.113.5"))
        messages = self.harness.collect(0.35)

        tcp_lines = logs(messages, "TCP")
        self.assertEqual(len(tcp_lines), 1, tcp_lines)
        self.assertIn("api.example.test -> 203.0.113.5:443", tcp_lines[0])


def udp_endpoint(pid=100, address="0.0.0.0", port=5353):
    return {"pid": pid, "local_addr": address, "local_port": port}


class UdpTests(unittest.TestCase):
    def test_endpoint_is_logged_once_without_state(self):
        harness = WorkerHarness(udp_collector=lambda: [udp_endpoint()])
        lines = logs(harness.collect(), "UDP")
        harness.finish()
        self.assertEqual(len(lines), 1)
        self.assertIn("PID=100", lines[0])
        self.assertIn("0.0.0.0:5353", lines[0])
        self.assertIn("local endpoint", lines[0])
        self.assertNotIn("connected", lines[0])
        self.assertNotIn("attempting", lines[0])

    def test_other_process_endpoint_is_ignored(self):
        harness = WorkerHarness(udp_collector=lambda: [udp_endpoint(pid=999)])
        self.assertEqual(logs(harness.collect(), "UDP"), [])
        harness.finish()

    def test_endpoint_returning_after_gap_is_reported_again(self):
        state = [udp_endpoint()]
        harness = WorkerHarness(udp_collector=lambda: list(state))
        first = harness.collect(0.2)
        state.clear()
        middle = harness.collect(0.2)
        state.append(udp_endpoint())
        last = harness.collect(0.3)
        harness.finish()
        self.assertEqual(logs(first + middle, "UDP"), logs(first, "UDP"))
        self.assertEqual(len(logs(first + middle + last, "UDP")), 2)

    def test_udp_can_be_switched_off(self):
        harness = WorkerHarness(include_udp=False, udp_collector=lambda: [udp_endpoint()])
        self.assertEqual(logs(harness.collect(), "UDP"), [])
        harness.finish()

    def test_udp_failure_is_reported_and_tcp_continues(self):
        def broken():
            raise cm.CollectorError("no table")

        harness = WorkerHarness(
            udp_collector=broken,
            tcp_collector=lambda: [connection()],
        )
        messages = harness.collect()
        harness.finish()
        errors = [message for message in messages if message.get("type") == "error"]
        self.assertTrue(any("UDP snapshot" in message["text"] for message in errors))
        self.assertTrue(logs(messages, "TCP"))

    def test_stats_count_udp(self):
        harness = WorkerHarness(udp_collector=lambda: [udp_endpoint()])
        messages = harness.collect()
        harness.finish()
        self.assertTrue(any(entry.get("udp") == 1 for entry in stats(messages)))


class CacheBoundTests(unittest.TestCase):
    def test_stale_entries_are_dropped(self):
        store = {"old%d" % index: 0.0 for index in range(10)}
        with mock.patch.object(cm, "MAX_DEDUPE_KEYS", 3):
            cm.MonitorWorker._prune_dedupe(store, 5.0)
        self.assertEqual(store, {})

    def test_fresh_entries_are_trimmed_to_limit(self):
        now = time.monotonic()
        store = {"fresh%d" % index: now for index in range(10)}
        with mock.patch.object(cm, "MAX_DEDUPE_KEYS", 3):
            cm.MonitorWorker._prune_dedupe(store, 60.0)
        self.assertLessEqual(len(store), 3)

    def test_event_level_is_informational(self):
        self.assertEqual(cm.EVENT_LEVEL, 4, "connection events are informational, not verbose")

    def test_failure_cache_stays_bounded(self):
        source = FakeEventSource()
        with mock.patch.object(cm, "MAX_DEDUPE_KEYS", 2):
            harness = WorkerHarness(event_source_factory=lambda: source)
            harness.collect(0.15)
            events = [create_event()]
            for index in range(6):
                events.append(
                    connect_event(status="-1073741258", address="203.0.113.%s" % (index + 1))
                )
            source.emit(events)
            harness.collect(0.35)
            harness.finish()
        self.assertLessEqual(len(harness.worker.event_seen), 2)



    def test_unavailable_source_is_reported_once(self):
        harness = WorkerHarness(event_source_factory=lambda: BrokenEventSource())
        messages = harness.collect(0.35)
        harness.finish()

        info = [m["text"] for m in messages if m.get("type") == "log"]
        unavailable = [text for text in info if "Connection events unavailable" in text]
        self.assertEqual(len(unavailable), 1, info)
        self.assertIn("code 5", unavailable[0])
        self.assertTrue(stats(messages), "socket journal keeps working without events")


if __name__ == "__main__":
    unittest.main()
