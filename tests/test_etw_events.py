"""Tests for the AFD event normaliser - synthetic events, no live trace."""

import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import etw_events as etw

XML_SAMPLE = """<?xml version="1.0" encoding="UTF-8"?>
<Events>
  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System><EventID>1000</EventID><Task>AfdCreate</Task></System>
    <EventData>
      <Data Name="ProcessId">4242</Data>
      <Data Name="Endpoint">0xffff800012345678</Data>
      <Data Name="AddressFamily">2</Data>
    </EventData>
  </Event>
  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System><EventID>1018</EventID><Task>AfdConnectWithAddress</Task></System>
    <EventData>
      <Data Name="Endpoint">0xffff800012345678</Data>
      <Data Name="Status">0</Data>
      <Data Name="Address">203.0.113.5</Data>
      <Data Name="Port">443</Data>
    </EventData>
  </Event>
</Events>
"""


def create_event(endpoint="0x1", pid=4242):
    return {
        "id": etw.EVENT_CREATE,
        "task": "AfdCreate",
        "data": {"Endpoint": endpoint, "ProcessId": str(pid), "AddressFamily": "2"},
    }


def connect_event(endpoint="0x1", status="0", address="203.0.113.5", port="443", event_id=1018):
    return {
        "id": event_id,
        "task": "AfdConnectWithAddress",
        "data": {"Endpoint": endpoint, "Status": status, "Address": address, "Port": port},
    }


class XmlParsingTests(unittest.TestCase):
    def test_named_fields_are_kept(self):
        events = etw.parse_event_xml(XML_SAMPLE)
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0]["id"], 1000)
        self.assertEqual(events[0]["data"]["ProcessId"], "4242")
        self.assertEqual(events[1]["data"]["Address"], "203.0.113.5")


class StatusTests(unittest.TestCase):
    def test_signed_numeric_status(self):
        self.assertEqual(etw.parse_status("-1073741258"), 0xC0000236)

    def test_success(self):
        self.assertEqual(etw.status_result(etw.parse_status("0")), "connected")

    def test_refused(self):
        self.assertEqual(etw.status_result(0xC0000236), "refused")

    def test_timeout(self):
        self.assertEqual(etw.status_result(0xC00000B5), "timed out")

    def test_unknown_failure_is_generic(self):
        self.assertEqual(etw.status_result(0x12345678), "failed")

    def test_missing_status_stays_empty(self):
        self.assertIsNone(etw.parse_status(""))
        self.assertIsNone(etw.status_result(None))


class AddressTests(unittest.TestCase):
    def test_dotted(self):
        self.assertEqual(etw.parse_address("203.0.113.5"), "203.0.113.5")

    def test_invalid(self):
        for value in ("", None, "300.1.1.1", "not-an-address"):
            with self.subTest(value=value):
                self.assertIsNone(etw.parse_address(value))

    def test_sockaddr_bytes(self):
        raw = struct.pack("<HH", 2, 443) + bytes([203, 0, 113, 5]) + bytes(8)
        self.assertEqual(etw.parse_address(raw.hex()), "203.0.113.5")

    def test_raw_sockaddr_bytes(self):
        raw = struct.pack("<H", 2) + struct.pack(">H", 443) + bytes([203, 0, 113, 5]) + bytes(8)
        self.assertEqual(etw.parse_address(raw), "203.0.113.5")
        self.assertEqual(etw.parse_port(raw), 443)

    def test_ipv6_sockaddr_bytes(self):
        raw = (
            struct.pack("<H", 23)
            + struct.pack(">H", 443)
            + bytes(4)
            + bytes.fromhex("20010db8000000000000000000000001")
        )
        self.assertEqual(etw.parse_address(raw), "2001:db8::1")

    def test_connect_with_raw_address_gets_port(self):
        raw = struct.pack("<H", 2) + struct.pack(">H", 8443) + bytes([198, 51, 100, 7]) + bytes(8)
        normalizer = etw.ConnectNormalizer()
        normalizer.feed(create_event(endpoint="0x3"))
        record = normalizer.feed(
            {"id": 1018, "data": {"Endpoint": "0x3", "Status": "0", "Address": raw}}
        )
        self.assertEqual(record["address"], "198.51.100.7")
        self.assertEqual(record["port"], 8443)

    def test_port(self):
        self.assertEqual(etw.parse_port("443"), 443)
        self.assertIsNone(etw.parse_port("0"))
        self.assertIsNone(etw.parse_port("70000"))
        self.assertIsNone(etw.parse_port(""))


class NormalizerTests(unittest.TestCase):
    def test_connect_after_create_gets_owner(self):
        normalizer = etw.ConnectNormalizer()
        self.assertIsNone(normalizer.feed(create_event()))
        record = normalizer.feed(connect_event())
        self.assertEqual(record["pid"], 4242)
        self.assertEqual(record["address"], "203.0.113.5")
        self.assertEqual(record["port"], 443)
        self.assertEqual(record["result"], "connected")

    def test_connect_without_owner_is_dropped(self):
        normalizer = etw.ConnectNormalizer()
        self.assertIsNone(normalizer.feed(connect_event(endpoint="0xdead")))

    def test_close_forgets_owner(self):
        normalizer = etw.ConnectNormalizer()
        normalizer.feed(create_event(endpoint="0x9", pid=7))
        normalizer.feed({"id": etw.EVENT_CLOSE, "task": "AfdClose", "data": {"Endpoint": "0x9"}})
        self.assertIsNone(normalizer.feed(connect_event(endpoint="0x9")))

    def test_refused_result(self):
        normalizer = etw.ConnectNormalizer()
        normalizer.feed(create_event(endpoint="0x2"))
        record = normalizer.feed(connect_event(endpoint="0x2", status="-1073741258"))
        self.assertEqual(record["status"], 0xC0000236)
        self.assertEqual(record["result"], "refused")

    def test_connect_without_address_is_kept_without_address(self):
        normalizer = etw.ConnectNormalizer()
        normalizer.feed(create_event(endpoint="0x3"))
        record = normalizer.feed(
            {"id": 1017, "task": "AfdConnect", "data": {"Endpoint": "0x3", "Status": "0"}}
        )
        self.assertEqual(record["pid"], 4242)
        self.assertIsNone(record["address"])
        self.assertEqual(record["result"], "connected")

    def test_broken_status_has_no_result(self):
        normalizer = etw.ConnectNormalizer()
        normalizer.feed(create_event(endpoint="0x4"))
        record = normalizer.feed(connect_event(endpoint="0x4", status="not-a-status"))
        self.assertIsNone(record["status"])
        self.assertIsNone(record["result"])


class DnsTests(unittest.TestCase):
    def test_query_event(self):
        record = etw.DnsNormalizer().feed(
            {"id": 3006, "pid": 100, "data": {"QueryName": "api.example.test.", "QueryType": "1"}}
        )
        self.assertEqual(record["name"], "api.example.test")
        self.assertEqual(record["phase"], "query")
        self.assertEqual(record["pid"], 100)

    def test_response_event_keeps_address(self):
        normalizer = etw.DnsNormalizer()
        record = normalizer.feed(
            {
                "id": 3008,
                "pid": 100,
                "data": {"QueryName": "api.example.test", "QueryResults": "203.0.113.5;2001:db8::1"},
            }
        )
        self.assertEqual(record["phase"], "response")
        self.assertEqual(record["address"], "203.0.113.5")
        self.assertEqual(normalizer.name_for(100, "203.0.113.5"), "api.example.test")
        self.assertIsNone(normalizer.name_for(101, "203.0.113.5"))

    def test_non_host_values_are_rejected(self):
        normalizer = etw.DnsNormalizer()
        for value in ("", "1.2.3.4", "192.168.1.1.", "two words.test", "x" * 300):
            with self.subTest(value=value):
                self.assertIsNone(
                    normalizer.feed({"id": 3006, "pid": 1, "data": {"QueryName": value}})
                )

    def test_single_label_intranet_name_is_kept(self):
        record = etw.DnsNormalizer().feed(
            {"id": 3006, "pid": 1, "data": {"QueryName": "intranet-host"}}
        )
        self.assertEqual(record["name"], "intranet-host")

    def test_missing_pid_is_ignored(self):
        self.assertIsNone(
            etw.DnsNormalizer().feed({"id": 3006, "data": {"QueryName": "a.test"}})
        )


if __name__ == "__main__":
    unittest.main()
