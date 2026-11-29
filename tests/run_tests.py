#!/usr/bin/env python3
"""Test entry point: runs the suite and logs every step to console and to a file.

Usage: python tests/run_tests.py [unittest args]
Log:   %TEMP%\\connectmonitor-tests\\tests-<timestamp>.log
"""

import datetime
import hashlib
import logging
import os
import sys
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TESTS = os.path.join(ROOT, "tests")
LOG_DIR = os.path.join(os.environ.get("TEMP", ROOT), "connectmonitor-tests")
os.makedirs(LOG_DIR, exist_ok=True)
LOG_PATH = os.path.join(
    LOG_DIR, "tests-%s.log" % datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
)

LOGGER = logging.getLogger("connectmonitor-tests")
LOGGER.setLevel(logging.INFO)
FORMAT = logging.Formatter("[%(asctime)s] %(levelname)-5s %(message)s", "%H:%M:%S")
for handler in (
    logging.FileHandler(LOG_PATH, encoding="utf-8"),
    logging.StreamHandler(sys.stdout),
):
    handler.setFormatter(FORMAT)
    LOGGER.addHandler(handler)


class LoggingResult(unittest.TextTestResult):
    def startTest(self, test):
        self._started_at = time.monotonic()
        super().startTest(test)
        LOGGER.info("RUN   %s", test.id())

    def _finished(self, test, status):
        elapsed = time.monotonic() - getattr(self, "_started_at", time.monotonic())
        LOGGER.info("%-5s %s (%.2fs)", status, test.id(), elapsed)

    def addSuccess(self, test):
        super().addSuccess(test)
        self._finished(test, "OK")

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self._finished(test, "FAIL")

    def addError(self, test, err):
        super().addError(test, err)
        self._finished(test, "ERROR")

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self._finished(test, "SKIP")


def log_sha256():
    with open(LOG_PATH, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()[:16]


def main(argv):
    started = time.monotonic()
    LOGGER.info("start: argv=%s cwd=%s log=%s", argv, os.getcwd(), LOG_PATH)
    if ROOT not in sys.path:
        sys.path.insert(0, ROOT)

    LOGGER.info("== STAGE 1/2: discover and run suite: %s ==", TESTS)
    suite = unittest.TestLoader().discover(TESTS, pattern="test_*.py")
    runner = unittest.TextTestRunner(
        stream=sys.stdout, verbosity=2, resultclass=LoggingResult
    )
    result = runner.run(suite)

    LOGGER.info("== STAGE 2/2: summary ==")
    checked = result.testsRun
    bad = len(result.failures) + len(result.errors)
    LOGGER.info(
        "tests=%s failures=%s errors=%s skipped=%s duration=%.2fs",
        checked,
        len(result.failures),
        len(result.errors),
        len(result.skipped),
        time.monotonic() - started,
    )
    status = "OK" if bad == 0 else "FAIL"
    LOGGER.info("result: %s, log=%s", status, LOG_PATH)
    LOGGER.info("log sha256[:16]=%s", log_sha256())
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
