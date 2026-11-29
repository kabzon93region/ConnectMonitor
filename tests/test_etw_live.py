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


if __name__ == "__main__":
    unittest.main()
