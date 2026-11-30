"""Structure layout and helper tests for the ETW bridge - no live trace needed."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import etw_live


class LayoutTests(unittest.TestCase):
    def test_sizes_match_windows_sdk(self):
        self.assertEqual(etw_live.check_layout(), [])

    def test_expected_record_size(self):
        import ctypes

        self.assertEqual(ctypes.sizeof(etw_live.EVENT_RECORD), 120)

    def test_session_properties_size(self):
        import ctypes

        self.assertEqual(ctypes.sizeof(etw_live.EVENT_TRACE_PROPERTIES), 120)


class GuidTests(unittest.TestCase):
    def test_provider_guid_parsing(self):
        guid = etw_live.guid_from_string("e53c6823-7bb8-44bb-90dc-3f86090d48a6")
        self.assertEqual(guid.Data1, 0xE53C6823)
        self.assertEqual(guid.Data2, 0x7BB8)

    def test_braced_guid_parsing(self):
        guid = etw_live.guid_from_string("{e53c6823-7bb8-44bb-90dc-3f86090d48a6}")
        self.assertEqual(guid.Data3, 0x44BB)

    def test_invalid_guid_raises(self):
        with self.assertRaises(etw_live.EtwError):
            etw_live.guid_from_string("not-a-guid")


class ErrorTests(unittest.TestCase):
    def test_code_is_kept(self):
        error = etw_live.EtwError("denied", 5)
        self.assertEqual(error.code, 5)
        self.assertEqual(str(error), "denied")


class DispatchTests(unittest.TestCase):
    """The record -> dict bridge, with a stub reader instead of TDH."""

    class FakeReader:
        def __init__(self, values):
            self.values = values

        def pointer_value(self, record, name):
            return self.values.get(name)

        def uint(self, record, name, size=4):
            return self.values.get(name)

        def text(self, record, name, size=512, index=0):
            return self.values.get(name)

        def address(self, record):
            return self.values.get("Address")

    def dispatch(self, event_id, header_pid, values, expect=1):
        trace = etw_live.LiveTrace("ConnectMonitorTest", ["e53c6823-7bb8-44bb-90dc-3f86090d48a6"])
        trace._reader = self.FakeReader(values)
        captured = []
        trace.on_event = captured.append
        descriptor = type("Descriptor", (), {"Id": event_id})()
        header = type("Header", (), {"EventDescriptor": descriptor, "ProcessId": header_pid})()
        record = type("Record", (), {"contents": type("Contents", (), {"EventHeader": header})()})()
        trace._dispatch(record)
        self.assertEqual(len(captured), expect)
        return captured[0] if captured else None

    def test_data_transfer_event_is_ignored(self):
        self.assertIsNone(self.dispatch(1003, 4, {"Endpoint": "0x10"}, expect=0))

    def test_create_event_uses_payload_owner(self):
        event = self.dispatch(1000, 4, {"Endpoint": "0x10", "ProcessId": "0x1092"})
        self.assertEqual(event["data"]["ProcessId"], "4242")
        self.assertEqual(event["data"]["Endpoint"], "0x10")

    def test_create_event_without_payload_keeps_header_pid(self):
        event = self.dispatch(1000, 7, {"Endpoint": "0x10"})
        self.assertEqual(event["data"]["ProcessId"], "7")

    def test_connect_event_keeps_sockaddr_and_status(self):
        sockaddr = b"\x02\x00\x01\xbb" + bytes([203, 0, 113, 5]) + bytes(8)
        event = self.dispatch(
            1018,
            4,
            {"Endpoint": "0x10", "Status": 0xC0000236, "Address": sockaddr},
        )
        self.assertEqual(event["data"]["Address"], sockaddr)
        self.assertEqual(int(event["data"]["Status"]), 0xC0000236)

    def test_dns_event_uses_header_process(self):
        event = self.dispatch(3006, 7777, {"QueryName": "example.com", "QueryType": 1})
        self.assertEqual(event["data"]["ProcessId"], "7777")
        self.assertEqual(event["data"]["QueryName"], "example.com")


if __name__ == "__main__":
    unittest.main()



