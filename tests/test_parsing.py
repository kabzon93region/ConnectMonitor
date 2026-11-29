"""Pure parsing and helper tests - no GUI, no network access."""

import os
import socket
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import ConnectMonitor as cm


class NetstatParsingTests(unittest.TestCase):
    SAMPLE = """
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    127.0.0.1:50000        203.0.113.5:443        ESTABLISHED     4242
  TCP    192.168.1.10:50001     203.0.113.6:443        SYN_SENT        4242
  TCP    192.168.1.10:50002     203.0.113.7:443        CLOSE_WAIT      4242
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       912
  TCP    [::1]:50003            [::1]:443              ESTABLISHED     4242
  UDP    0.0.0.0:5353           *:*                                    4242
"""

    def test_keeps_established_and_syn_sent(self):
        rows = cm.parse_netstat_table(self.SAMPLE)
        self.assertEqual(len(rows), 2)
        states = [row["state"] for row in rows]
        self.assertEqual(states, ["ESTABLISHED", "SYN_SENT"])
        self.assertEqual(rows[0]["pid"], 4242)
        self.assertEqual(rows[0]["remote_ip"], "203.0.113.5")
        self.assertEqual(rows[0]["remote_port"], 443)
        self.assertEqual(rows[0]["local"], "127.0.0.1:50000")

    def test_drops_listening_and_closed_states(self):
        rows = cm.parse_netstat_table(self.SAMPLE)
        self.assertNotIn("CLOSE_WAIT", [row["state"] for row in rows])
        self.assertTrue(all(row["remote_port"] != 0 for row in rows))

    def test_empty_output_is_empty_snapshot(self):
        self.assertEqual(cm.parse_netstat_table(""), [])


class UdpTableTests(unittest.TestCase):
    @staticmethod
    def row(pid=100, address="0.0.0.0", port=5353):
        raw_address = struct.unpack("<I", socket.inet_aton(address))[0]
        raw_port = struct.unpack("<I", struct.pack(">H", port) + b"\x00\x00")[0]
        return struct.pack("<III", raw_address, raw_port, pid)

    def test_rows_are_decoded(self):
        raw = struct.pack("<I", 2) + self.row(100, "0.0.0.0", 5353) + self.row(200, "127.0.0.1", 53)
        rows = cm.parse_udp_rows(raw, 2)
        self.assertEqual(
            rows,
            [
                {"pid": 100, "local_addr": "0.0.0.0", "local_port": 5353},
                {"pid": 200, "local_addr": "127.0.0.1", "local_port": 53},
            ],
        )

    def test_zero_port_is_skipped(self):
        raw = struct.pack("<I", 1) + self.row(100, "0.0.0.0", 0)
        self.assertEqual(cm.parse_udp_rows(raw, 1), [])

    def test_truncated_table_is_an_error(self):
        raw = struct.pack("<I", 2) + self.row()
        with self.assertRaises(cm.CollectorError):
            cm.parse_udp_rows(raw, 2)


class IntervalTests(unittest.TestCase):
    def test_plain_value(self):
        self.assertEqual(cm.coerce_interval("2.5"), 2.5)

    def test_comma_decimal(self):
        self.assertEqual(cm.coerce_interval("2,5"), 2.5)

    def test_empty_uses_default(self):
        self.assertEqual(cm.coerce_interval(""), cm.DEFAULT_INTERVAL)

    def test_clamped_to_bounds(self):
        self.assertEqual(cm.coerce_interval("0.1"), cm.MIN_INTERVAL)
        self.assertEqual(cm.coerce_interval("999"), cm.MAX_INTERVAL)

    def test_rejects_broken_values(self):
        for value in ("abc", "inf", "-inf", "nan", "-1", "0"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    cm.coerce_interval(value)


class KeyTests(unittest.TestCase):
    def test_tcp_key_includes_pid_and_local(self):
        first = cm.tcp_key(10, "127.0.0.1:1", "203.0.113.5", 443)
        second = cm.tcp_key(11, "127.0.0.1:1", "203.0.113.5", 443)
        third = cm.tcp_key(10, "127.0.0.1:2", "203.0.113.5", 443)
        self.assertNotEqual(first, second)
        self.assertNotEqual(first, third)


class StateLabelTests(unittest.TestCase):
    def test_only_confirmed_states_have_labels(self):
        self.assertEqual(cm.STATE_LABELS["ESTABLISHED"], "connected")
        self.assertEqual(cm.STATE_LABELS["SYN_SENT"], "attempting")
        self.assertNotIn("CLOSE_WAIT", cm.STATE_LABELS)
        self.assertNotIn("LISTENING", cm.STATE_LABELS)


class ExportTests(unittest.TestCase):
    def test_export_describes_limits_and_journal(self):
        events = [
            (
                "12:00:00",
                "tcp",
                "TCP  PID=42  -> 203.0.113.5:443  (local 127.0.0.1:50000)  connected",
            )
        ]
        text = cm.build_export_text(
            "demo",
            {42},
            "2026-11-29 12:00:00",
            {"sockets": 1, "active": 1},
            events,
        )
        self.assertIn("Process filter: demo", text)
        self.assertIn("Target PIDs at export: 42", text)
        self.assertIn("Sockets seen: 1", text)
        self.assertIn("requested target", text.lower())
        self.assertIn("-> 203.0.113.5:443  (local 127.0.0.1:50000)", text)
        self.assertIn("Journal (1 lines)", text)
        self.assertTrue(text.endswith("\n"))

    def test_export_explains_that_dns_is_process_attributed(self):
        text = cm.build_export_text("demo", set(), "-", {}, [])
        self.assertIn("shared system cache is never read", text)
        self.assertNotIn("system cache, not this process", text)


if __name__ == "__main__":
    unittest.main()
