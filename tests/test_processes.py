"""Process snapshot, descendants and name matching - no GUI, no live queries."""

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import ConnectMonitor as cm


def rows(*items):
    return [
        {"pid": pid, "ppid": ppid, "name": name, "exe": exe}
        for pid, ppid, name, exe in items
    ]


class ChildrenTests(unittest.TestCase):
    def test_nested_descendants(self):
        snapshot = rows(
            (1, 0, "root.exe", r"C:\root.exe"),
            (2, 1, "child.exe", r"C:\child.exe"),
            (3, 2, "grand.exe", r"C:\grand.exe"),
            (9, 0, "other.exe", r"C:\other.exe"),
        )
        self.assertEqual(cm.collect_children({1}, snapshot), {2, 3})

    def test_no_children(self):
        snapshot = rows((1, 0, "root.exe", r"C:\root.exe"))
        self.assertEqual(cm.collect_children({1}, snapshot), set())

    def test_parent_cycle_terminates(self):
        snapshot = rows((1, 2, "a.exe", "a"), (2, 1, "b.exe", "b"))
        self.assertEqual(cm.collect_children({1}, snapshot), {2})
        self.assertEqual(cm.collect_children({2}, snapshot), {1})

    def test_build_children_map(self):
        snapshot = rows((1, 0, "a", "a"), (2, 1, "b", "b"), (3, 1, "c", "c"))
        self.assertEqual(cm.build_children_map(snapshot)[1], [2, 3])


class SnapshotFailureTests(unittest.TestCase):
    def test_psutil_failure_becomes_collector_error(self):
        with mock.patch.object(cm.psutil, "process_iter", side_effect=cm.psutil.Error("boom")):
            with self.assertRaises(cm.CollectorError):
                cm.collect_process_snapshot()


class FindPidsTests(unittest.TestCase):
    SNAPSHOT = rows(
        (10, 1, "chrome.exe", r"C:\Program Files\Chrome\chrome.exe"),
        (11, 1, "notepad.exe", r"C:\Windows\notepad.exe"),
    )

    def test_matches_name_case_insensitively(self):
        self.assertEqual(cm.find_pids_by_name("CHROME", self.SNAPSHOT), {10})

    def test_matches_exe_path(self):
        self.assertEqual(cm.find_pids_by_name("program files", self.SNAPSHOT), {10})

    def test_multiple_matches(self):
        self.assertEqual(cm.find_pids_by_name("exe", self.SNAPSHOT), {10, 11})

    def test_empty_needle(self):
        self.assertEqual(cm.find_pids_by_name("  ", self.SNAPSHOT), set())

    def test_no_match(self):
        self.assertEqual(cm.find_pids_by_name("firefox", self.SNAPSHOT), set())


if __name__ == "__main__":
    unittest.main()
