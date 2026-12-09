"""The packaged active scan says when the site throttled it, and warns when requests stayed refused."""
import unittest
from unittest.mock import Mock, patch

import zap_common

BACKOFF = "stats.ascan.backoff."


def backoff(throttled=0, retried=0, refused=0, wait_millis=0):
    return {BACKOFF + "throttled": str(throttled), BACKOFF + "retried": str(retried),
            BACKOFF + "refused": str(refused), BACKOFF + "waitMillis": str(wait_millis)}


class TestActiveScanThrottling(unittest.TestCase):
    def scan(self, before, after):
        """Run the packaged active scan with back-off statistics that change from ``before`` to ``after``."""
        zap = Mock()
        zap.ascan.scanners.return_value = [{"id": "40012", "enabled": "true"}]
        scanned = [False]

        def start(*args, **kwargs):
            scanned[0] = True
            return "3"
        zap.ascan.scan.side_effect = start
        zap.ascan.status.return_value = "100"
        zap.ascan.scan_progress.return_value = []

        def stats(keyprefix):
            self.assertEqual(keyprefix, BACKOFF)
            values = after if scanned[0] else before
            if isinstance(values, Exception):
                raise values
            return values
        zap.stats.stats.side_effect = stats
        with patch("time.sleep"):
            zap_common.zap_active_scan(zap, "http://target.example.com", "Default Policy")
        return zap

    def logs(self, before, after):
        with self.assertLogs(level="INFO") as logs:
            self.scan(before, after)
            # assertLogs needs one record; this one is not a finding.
            zap_common.logging.info("end of scan")
        return logs.output[:-1]

    def test_refused_requests_are_a_target_warning(self):
        lines = self.logs({}, backoff(throttled=12, retried=9, refused=3, wait_millis=14_500))
        self.assertEqual(len(lines), 1)
        self.assertIn("WARNING", lines[0])
        self.assertIn("[WZ-TARGET] The site throttled the active scan 12 time(s)", lines[0])
        self.assertIn("waited 14 seconds in all, but 3 request(s) were still refused", lines[0])
        self.assertIn('-z "-config scanner.threadPerHost=2"', lines[0])

    def test_throttling_that_the_wait_resolved_is_only_noted(self):
        lines = self.logs(backoff(throttled=2, retried=2, wait_millis=1000),
                          backoff(throttled=7, retried=7, wait_millis=6000))
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("INFO"), lines[0])
        self.assertIn("throttled the active scan 5 time(s). WireZap waited 5 seconds", lines[0])

    def test_no_throttling_says_nothing(self):
        self.assertEqual(self.logs({}, {}), [])
        self.assertEqual(self.logs(backoff(throttled=4, refused=1), backoff(throttled=4, refused=1)), [])

    def test_unreadable_statistics_say_nothing(self):
        self.assertEqual(self.logs(OSError("control unavailable"), backoff(throttled=3, refused=3)), [])
        self.assertEqual(self.logs({}, {BACKOFF + "throttled": "many"}), [])


if __name__ == "__main__":
    unittest.main()
