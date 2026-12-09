"""The packaged active scan says when the site throttled it, and what it could not assess."""
import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import Mock, patch

import zap_common

BACKOFF = "stats.ascan.backoff."


def backoff(throttled=0, retried=0, refused=0, not_resent=0, held_back=0, hosts_stopped=0, wait_millis=0,
            unanswered=None):
    stats = {BACKOFF + "throttled": str(throttled), BACKOFF + "retried": str(retried),
             BACKOFF + "refused": str(refused), BACKOFF + "notResent": str(not_resent),
             BACKOFF + "heldBack": str(held_back), BACKOFF + "hostsStopped": str(hosts_stopped),
             BACKOFF + "waitMillis": str(wait_millis)}
    for rule, count in (unanswered or {}).items():
        stats[BACKOFF + "unanswered." + rule] = str(count)
    return stats


class TestActiveScanThrottling(unittest.TestCase):
    def setUp(self):
        zap_common.reset_assessment()
        self.addCleanup(zap_common.reset_assessment)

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

    def test_unanswered_requests_are_a_target_warning_and_an_incomplete_assessment(self):
        lines = self.logs({}, backoff(throttled=12, retried=9, refused=3, not_resent=2, held_back=1,
                                      wait_millis=14_500, unanswered={"40018": 4, "40012": 2}))
        self.assertEqual(len(lines), 1)
        self.assertIn("WARNING", lines[0])
        self.assertIn("[WZ-TARGET] The site throttled the active scan 12 time(s)", lines[0])
        self.assertIn("waited 14 seconds in all, but 6 request(s) of 2 rule(s) got no real answer: 3 refused "
                      "again, 2 not sent again because their method may change data, 1 held back", lines[0])
        self.assertIn('-z "-config scanner.threadPerHost=2"', lines[0])
        self.assertEqual(zap_common.unanswered_rules, {"40018": 4, "40012": 2})
        self.assertEqual(zap_common.assessment_gaps,
                         ["the site gave no real answer to 6 active scan request(s) of 2 rule(s)"])

    def test_only_the_requests_of_this_scan_count(self):
        self.logs(backoff(throttled=3, refused=1, unanswered={"40018": 1}),
                  backoff(throttled=5, refused=2, unanswered={"40018": 2, "90020": 1}))
        self.assertEqual(zap_common.unanswered_rules, {"40018": 1, "90020": 1})

    def test_a_host_stopped_for_a_long_wait_is_an_incomplete_assessment(self):
        lines = self.logs({}, backoff(throttled=3, hosts_stopped=1))
        self.assertEqual(len(lines), 1)
        self.assertIn("[WZ-TARGET] The site asked the active scan to wait longer than -config "
                      "wirezap.ascan.backoff.maxSeconds allows, so the scan of 1 host(s) stopped", lines[0])
        self.assertEqual(zap_common.assessment_gaps,
                         ["the site asked for a longer wait than allowed, so the active scan of 1 host(s) stopped"])

    def test_throttling_that_the_wait_resolved_is_only_noted(self):
        lines = self.logs(backoff(throttled=2, retried=2, wait_millis=1000),
                          backoff(throttled=7, retried=7, wait_millis=6000))
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("INFO"), lines[0])
        self.assertIn("throttled the active scan 5 time(s). WireZap waited 5 seconds", lines[0])
        self.assertEqual(zap_common.assessment_gaps, [])
        self.assertEqual(zap_common.unanswered_rules, {})

    def test_no_throttling_says_nothing(self):
        self.assertEqual(self.logs({}, {}), [])
        self.assertEqual(self.logs(backoff(throttled=4, refused=1, unanswered={"40018": 1}),
                                   backoff(throttled=4, refused=1, unanswered={"40018": 1})), [])
        self.assertEqual(zap_common.assessment_gaps, [])

    def test_unreadable_statistics_say_nothing(self):
        self.assertEqual(self.logs(OSError("control unavailable"), backoff(throttled=3, refused=3)), [])
        self.assertEqual(self.logs({}, {BACKOFF + "throttled": "many"}), [])
        self.assertEqual(zap_common.assessment_gaps, [])

    def test_rules_with_unanswered_requests_are_incomplete_not_passing(self):
        zap_common.unanswered_rules.update({"40018": 4, "40012": 1, "99999": 2})
        pass_dict = {"40018": "SQL Injection", "40012": "Cross Site Scripting (Reflected)", "10020": "Headers"}
        output = io.StringIO()
        with redirect_stdout(output):
            moved = zap_common.take_incomplete_rules(pass_dict)
        self.assertEqual(moved, 2)
        self.assertEqual(pass_dict, {"10020": "Headers"})
        self.assertEqual(output.getvalue().splitlines(), [
            "INCOMPLETE: Cross Site Scripting (Reflected) [40012] x 1 unanswered request(s)",
            "INCOMPLETE: SQL Injection [40018] x 4 unanswered request(s)"])

    def test_the_verdict_lists_every_gap_and_says_nothing_when_complete(self):
        output = io.StringIO()
        with redirect_stdout(output):
            zap_common.print_assessment()
        self.assertEqual(output.getvalue(), "")
        with self.assertLogs(level="WARNING"):
            zap_common._incomplete(zap_common.zap_errors.TIME_LIMIT, "the Spider stopped at its time limit", "x")
            zap_common._incomplete(zap_common.zap_errors.TIME_LIMIT, "the Spider stopped at its time limit", "x")
            zap_common._incomplete(zap_common.zap_errors.TARGET, "the site gave no real answer to 2 request(s)", "y")
        with redirect_stdout(output):
            zap_common.print_assessment()
        self.assertEqual(output.getvalue(), "ASSESSMENT: INCOMPLETE - the Spider stopped at its time limit; "
                                            "the site gave no real answer to 2 request(s).\n")

    def test_a_spider_time_limit_is_an_incomplete_assessment(self):
        zap = Mock()
        zap.spider.scan.return_value = "1"
        with patch.object(zap_common, "_wait_for_spider", return_value=True), \
                patch.object(zap_common, "_spider_signin_unrevisited", return_value=None), \
                self.assertLogs(level="WARNING") as logs:
            zap_common.zap_spider(zap, "http://target.example.com")
        self.assertIn("Crawl coverage is incomplete", logs.output[0])
        self.assertEqual(zap_common.assessment_gaps, ["the Spider stopped at its time limit"])


if __name__ == "__main__":
    unittest.main()
