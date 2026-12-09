"""The packaged scans choose PTK's browser and report when PTK's browser analysis was incomplete."""
import os
import tempfile
import unittest
from unittest.mock import Mock, patch

import zap_common

PTK = {"id": "230000", "enabled": "true", "alertThreshold": "MEDIUM"}
CLIENT = "stats.client.spider."
LAUNCH = "stats.selenium.launch.2."


def client(started=0, finished=0, failed=0, time_limit=0):
    return {CLIENT + "started": str(started), CLIENT + "task.finished": str(finished),
            CLIENT + "task.failed": str(failed), CLIENT + "event.max.time": str(time_limit)}


class TestPtkBrowser(unittest.TestCase):
    def setUp(self):
        saved_browser = dict(zap_common.ptk_browser)
        saved_crawled = zap_common.client_map_crawled
        self.addCleanup(zap_common.ptk_browser.update, saved_browser)
        self.addCleanup(setattr, zap_common, "client_map_crawled", saved_crawled)

    def test_config_values_come_from_the_zap_options(self):
        values = zap_common._zap_config_values(
            '-silent -config a=b -config "ptk.activescan.browserId=chrome-headless" -config x')
        self.assertEqual(values, {"a": "b", "ptk.activescan.browserId": "chrome-headless"})
        self.assertEqual(zap_common._zap_config_values('-config "unclosed'), {})

    def test_a_browser_is_installed_when_its_program_or_configured_binary_exists(self):
        with patch.object(zap_common.shutil, "which", side_effect=lambda name: "/usr/bin/" + name
                          if name == "firefox-esr" else None):
            self.assertTrue(zap_common.browser_installed("firefox-headless"))
            self.assertFalse(zap_common.browser_installed("chrome-headless"))
            self.assertIsNone(zap_common.browser_installed("htmlunit"))
        with tempfile.TemporaryDirectory() as tmp, patch.object(zap_common.shutil, "which", return_value=None):
            binary = os.path.join(tmp, "chrome")
            config = {"selenium.chromeBinary": binary}
            self.assertFalse(zap_common.browser_installed("chrome-headless", config))
            with open(binary, "w") as stream:
                stream.write("#!/bin/sh\n")
            os.chmod(binary, 0o755)
            self.assertEqual(zap_common.browser_installed("chrome-headless", config), os.access(binary, os.X_OK))

    def test_ptk_uses_the_first_installed_browser_unless_the_options_name_one(self):
        installed = {"firefox": False, "chrome": True}
        with patch.object(zap_common, "browser_installed",
                          side_effect=lambda browser, config=None: installed[browser.split("-")[0]]):
            self.assertEqual(zap_common.ptk_browser_params(""),
                             ["-config", "ptk.activescan.browserId=chrome-headless"])
            self.assertEqual(zap_common.ptk_browser, {"id": "chrome-headless", "installed": True,
                                                      "client_spider_option": None})
            installed["firefox"] = True
            # Firefox is PTK's own default, so it needs no option.
            self.assertEqual(zap_common.ptk_browser_params("", client_spider_option="-j"), [])
            self.assertEqual(zap_common.ptk_browser["id"], "firefox-headless")
            self.assertEqual(zap_common.ptk_browser["client_spider_option"], "-j")
            # A browser the user names is kept, and checked.
            self.assertEqual(zap_common.ptk_browser_params("-config ptk.activescan.browserId=chrome-headless"), [])
            self.assertEqual(zap_common.ptk_browser["id"], "chrome-headless")
            installed.update(firefox=False, chrome=False)
            self.assertEqual(zap_common.ptk_browser_params(""), [])
            self.assertEqual(zap_common.ptk_browser, {"id": "firefox-headless", "installed": False,
                                                      "client_spider_option": None})
        # ZAP in a separate container: nothing here can see its browsers.
        self.assertEqual(zap_common.ptk_browser_params("", local=False), [])
        self.assertIsNone(zap_common.ptk_browser["installed"])

    def test_the_policy_decides_whether_ptk_runs(self):
        zap = Mock()
        for scanners, expected in (([PTK], True), ([{**PTK, "enabled": "false"}], False),
                                   ([{**PTK, "alertThreshold": "OFF"}], False), ([{"id": "40012"}], False),
                                   ("Does Not Exist", False)):
            with self.subTest(scanners=scanners):
                zap.ascan.scanners.return_value = scanners
                self.assertEqual(zap_common._ptk_rule_enabled(zap, "Default Policy"), expected)
        zap.ascan.scanners.side_effect = OSError("control unavailable")
        self.assertFalse(zap_common._ptk_rule_enabled(zap, "Default Policy"))

    def scan(self, before, after, *, launches=({}, {}), scanners=(PTK,), progress=None):
        """Run the packaged active scan with statistics that change from ``before`` to ``after``."""
        zap = Mock()
        zap.ascan.scanners.return_value = list(scanners)
        scanned = [False]

        def start(*args, **kwargs):
            scanned[0] = True
            return "3"
        zap.ascan.scan.side_effect = start
        zap.ascan.status.return_value = "100"
        zap.ascan.scan_progress.return_value = progress or []

        def stats(keyprefix):
            if keyprefix == CLIENT:
                values = after if scanned[0] else before
            else:
                values = launches[1] if scanned[0] else launches[0]
            if isinstance(values, Exception):
                raise values
            return values
        zap.stats.stats.side_effect = stats
        with patch("time.sleep"):
            zap_common.zap_active_scan(zap, "http://target.example.com", "Default Policy")
        return zap

    def warnings(self, *args, **kwargs):
        with self.assertLogs(level="WARNING") as logs:
            self.scan(*args, **kwargs)
            # assertLogs needs one record; this one is not a finding.
            zap_common.logging.warning("end of scan")
        return "\n".join(logs.output[:-1])

    def test_a_completed_browser_analysis_reports_nothing(self):
        zap_common.ptk_browser.update(id="firefox-headless", installed=True)
        self.assertEqual(self.warnings(client(), client(started=1, finished=4)), "")

    def test_no_pages_without_a_client_spider_run_advises_it(self):
        zap_common.ptk_browser.update(client_spider_option="-j")
        zap_common.client_map_crawled = False
        message = self.warnings(client(), client(started=1))
        self.assertIn("PTK browser analysis had no pages to visit", message)
        self.assertIn("Add -j to run it first.", message)
        self.assertNotIn("WZ-", message)

    def test_no_pages_after_a_client_spider_run_says_none_were_loaded(self):
        zap_common.client_map_crawled = True
        message = self.warnings(client(started=1, finished=9), client(started=2, finished=9))
        self.assertIn("PTK browser analysis visited no page", message)

    def test_a_browser_that_did_not_start_is_a_browser_warning(self):
        zap_common.ptk_browser.update(id="chrome-headless", installed=None)
        zap_common.client_map_crawled = True
        message = self.warnings(client(), client(started=1),
                                launches=({}, {LAUNCH + "chrome-headless.failure": "2",
                                               LAUNCH + "chrome-headless": "0"}))
        self.assertIn("[WZ-BROWSER] PTK browser analysis did not run: its browser chrome-headless did not start "
                      "(2 failed launches)", message)

    def test_a_rule_that_started_no_crawl_names_the_skip_reason(self):
        progress = ["http://target.example.com", {"HostProcess": [
            {"Plugin": ["PTK", "230000", "beta", "Skipped, no browser", "1", "0", "0"]}]}]
        message = self.warnings(client(), client(), progress=[progress[1]])
        self.assertIn("[WZ-BROWSER] PTK browser analysis did not run: its active scan rule started no browser "
                      "crawl (Skipped, no browser).", message)

    def test_failed_tasks_or_a_time_limit_make_the_analysis_incomplete(self):
        for after in (client(started=1, finished=3, failed=1), client(started=1, finished=3, time_limit=1)):
            with self.subTest(after=after):
                message = self.warnings(client(), after)
                self.assertIn("[WZ-BROWSER] PTK browser analysis is incomplete", message)

    def test_unreadable_statistics_make_the_health_unknown(self):
        message = self.warnings(OSError("control unavailable"), client(started=1, finished=1))
        self.assertIn("[WZ-BROWSER] PTK browser analysis health is unknown", message)

    def test_a_missing_browser_is_reported_before_the_scan_and_only_once(self):
        zap_common.ptk_browser.update(id="firefox-headless", installed=False)
        zap_common.client_map_crawled = True
        message = self.warnings(client(), client(started=1),
                                launches=({}, {LAUNCH + "firefox-headless.failure": "1"}))
        self.assertIn("[WZ-BROWSER] PTK browser analysis cannot run: no browser for firefox-headless is installed",
                      message)
        self.assertNotIn("did not start", message)

    def test_a_policy_without_ptk_reads_no_ptk_statistics(self):
        zap = self.scan(client(), client(), scanners=({"id": "40012", "enabled": "true"},))
        prefixes = {call.kwargs["keyprefix"] for call in zap.stats.stats.call_args_list}
        self.assertEqual(prefixes, {zap_common._BACKOFF_STATS})

    def test_a_client_spider_run_fills_the_client_map_unless_its_browser_failed(self):
        for after, crawled in ((client(started=1, finished=3), True), (client(started=1), False)):
            with self.subTest(after=after):
                zap = Mock()
                zap.clientSpider.scan.return_value = "7"
                zap.clientSpider.status.return_value = "100"
                zap.stats.stats.side_effect = [client(), after]
                zap_common.client_map_crawled = False
                with patch.object(zap_common.time, "monotonic", return_value=0), \
                        patch.object(zap_common.time, "sleep"):
                    try:
                        zap_common.zap_client_spider(zap, "http://fixture.invalid/", 0)
                    except zap_common.BrowserError:
                        pass
                self.assertEqual(zap_common.client_map_crawled, crawled)

    def test_a_client_spider_or_its_ajax_stand_in_fills_the_client_map(self):
        for outcome, crawled in (("completed", True), ("time_limit", True), ("unknown", False)):
            with self.subTest(outcome=outcome):
                zap_common.client_map_crawled = False
                with patch.object(zap_common, "_client_spider_outcome", return_value=outcome), \
                        patch.object(zap_common.zap_errors, "log_warning"):
                    zap_common._report_ajax_spider_outcome({}, {})
                self.assertEqual(zap_common.client_map_crawled, crawled)


if __name__ == "__main__":
    unittest.main()
