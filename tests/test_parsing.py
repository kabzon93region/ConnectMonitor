"""Pure parsing and helper tests - no GUI, no network access."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import ConnectMonitor as cm


class NetstatParsingTests(unittest.TestCase):
    SAMPLE = """
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    127.0.0.1:50000        203.0.113.5:443        ESTABLISHED     4242
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       912
  TCP    [::1]:50001            [::1]:443              ESTABLISHED     4242
  UDP    0.0.0.0:5353           *:*                                    4242
"""

    def test_keeps_established_ipv4_rows(self):
        rows = cm.parse_netstat_table(self.SAMPLE)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["pid"], 4242)
        self.assertEqual(rows[0]["remote_ip"], "203.0.113.5")
        self.assertEqual(rows[0]["remote_port"], 443)
        self.assertEqual(rows[0]["local"], "127.0.0.1:50000")

    def test_empty_output_is_empty_snapshot(self):
        self.assertEqual(cm.parse_netstat_table(""), [])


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
        for value in ("abc", "", " ", "inf", "-inf", "nan", "-1", "0"):
            if value.strip() == "":
                continue
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    cm.coerce_interval(value)


class NslookupParsingTests(unittest.TestCase):
    def test_english_label(self):
        text = "Server:  dns.local\nAddress:  192.168.1.1\n\nName:    dns.google\nAddress:  8.8.8.8\n"
        self.assertEqual(cm.parse_nslookup_output(text), "dns.google")

    def test_russian_label(self):
        text = "Server:  router\nAddress:  192.168.1.1\n\nИмя:     ya.ru.\nAddress:  5.255.255.242\n"
        self.assertEqual(cm.parse_nslookup_output(text), "ya.ru")

    def test_missing_name(self):
        text = "*** router can't find 203.0.113.5: Non-existent domain\n"
        self.assertIsNone(cm.parse_nslookup_output(text))


class DnsPayloadTests(unittest.TestCase):
    def test_empty_output(self):
        self.assertEqual(cm.parse_dns_payload(""), [])
        self.assertEqual(cm.parse_dns_payload("   "), [])

    def test_single_record(self):
        payload = '{"Name":"a.test","Type":1,"Data":"1.2.3.4"}'
        entries = cm.parse_dns_payload(payload)
        self.assertEqual(entries, [{"name": "a.test", "type": "1", "data": "1.2.3.4"}])

    def test_many_records_with_unicode(self):
        payload = '[{"Name":"пример.рф","Type":1,"Data":"5.6.7.8"},{"Name":"b.test","Type":28,"Data":"::1"}]'
        entries = cm.parse_dns_payload(payload)
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0]["name"], "пример.рф")

    def test_bad_json_raises(self):
        with self.assertRaises(cm.CollectorError):
            cm.parse_dns_payload("Name : broken")

    def test_skips_unusable_rows(self):
        payload = (
            '[{"Name":"zero.test","Type":1,"Data":"0.0.0.0"},'
            '{"Name":null,"Type":1,"Data":"1.1.1.1"},'
            '{"Name":"ok.test","Type":1,"Data":"2.2.2.2"}]'
        )
        entries = cm.parse_dns_payload(payload)
        self.assertEqual([entry["name"] for entry in entries], ["ok.test"])


class IpMapTests(unittest.TestCase):
    ENTRIES = [
        {"name": "a.test", "type": "1", "data": "1.2.3.4"},
        {"name": "ptr.test", "type": "12", "data": "reverse.test"},
        {"name": "b.test", "type": "1", "data": "1.2.3.4"},
        {"name": "six.test", "type": "28", "data": "fe80::1"},
    ]

    def test_maps_ipv4_and_keeps_latest_name(self):
        mapping = cm.build_ip_domain_map(self.ENTRIES)
        self.assertEqual(mapping, {"1.2.3.4": "b.test"})

    def test_limit_is_respected(self):
        mapping = cm.build_ip_domain_map(self.ENTRIES, limit=1)
        self.assertEqual(len(mapping), 1)


class UdpRowTests(unittest.TestCase):
    @staticmethod
    def _raw(rows):
        body = struct_pack_count(len(rows))
        for address, port, pid in rows:
            body += struct_pack_row(address, port, pid)
        return body

    def test_parses_local_endpoints(self):
        raw = self._raw([("127.0.0.1", 5353, 42), ("0.0.0.0", 67, 43)])
        rows = cm.parse_udp_rows(raw, 2)
        self.assertEqual(rows[0], {"pid": 42, "local_addr": "127.0.0.1", "local_port": 5353})
        self.assertEqual(rows[1]["local_port"], 67)

    def test_truncated_table_raises(self):
        raw = self._raw([("127.0.0.1", 5353, 42)])
        with self.assertRaises(cm.CollectorError):
            cm.parse_udp_rows(raw, 5)


class KeyTests(unittest.TestCase):
    def test_tcp_key_includes_pid_and_local(self):
        first = cm.tcp_key(10, "127.0.0.1:1", "203.0.113.5", 443)
        second = cm.tcp_key(11, "127.0.0.1:1", "203.0.113.5", 443)
        third = cm.tcp_key(10, "127.0.0.1:2", "203.0.113.5", 443)
        self.assertNotEqual(first, second)
        self.assertNotEqual(first, third)

    def test_udp_key_includes_pid(self):
        self.assertNotEqual(cm.udp_key(1, "0.0.0.0", 53), cm.udp_key(2, "0.0.0.0", 53))


class ExportTests(unittest.TestCase):
    def test_export_describes_limits_and_journal(self):
        events = [("12:00:00", "dns", "DNS  a.test  [1] -> 1.2.3.4  (system cache, not this process)")]
        text = cm.build_export_text(
            "demo",
            {42},
            "2026-11-29 12:00:00",
            {"observations": 0, "domains": 0, "ip_map": 1},
            events,
        )
        self.assertIn("Process filter: demo", text)
        self.assertIn("Target PIDs at export: 42", text)
        self.assertIn("shared by all programs", text)
        self.assertIn("DNS  a.test", text)
        self.assertIn("Journal (1 lines)", text)
        self.assertTrue(text.endswith("\n"))


def struct_pack_count(count):
    import struct

    return struct.pack("<I", count)


def struct_pack_row(address, port, pid):
    import socket
    import struct

    address_value = struct.unpack("<I", socket.inet_aton(address))[0]
    return struct.pack("<III", address_value, socket.htons(port), pid)


if __name__ == "__main__":
    unittest.main()
