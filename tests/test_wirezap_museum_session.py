from copy import deepcopy
import json
import signal
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import benchmark_wirezap_museum_session as session

from benchmark_wirezap_museum_session import (
    _plan_session, _wait_for_checkpoint, grade_final, later_arrivals, verify_checkpoint,
)
from benchmark_wirezap_museum import request_kinds
from evidence_wirezap_site_pair import EvidenceError
from fixture_wirezap_museum import museum_site
from test_wirezap_site_pair_evidence import DOC, exchange, seed


BOTH = ("museum", "collection")


class OneAttempt:
    stopped = False

    def is_set(self):
        return self.stopped

    def wait(self, _seconds):
        self.stopped = True


class MuseumSessionTests(unittest.TestCase):
    def test_measures_revisits_and_new_pages_with_or_without_retained_history(self):
        with museum_site() as site:
            museum, catalog = (site._servers[name] for name in BOTH)
            home = exchange(museum, "/")
            visit = exchange(museum, "/visit")
            checkpoint = verify_checkpoint([home, visit], site, site.arrivals(), BOTH, False)
            revisited = exchange(museum, "/", headers=DOC)
            stories = exchange(catalog, "/stories/", headers=DOC)
            for retained in ([], [visit], [visit, home]):
                with self.subTest(retained=len(retained)):
                    after = [seed(site.base), stories, *retained, revisited]
                    report = grade_final(checkpoint, after, site, site.arrivals(), BOTH, False)
                    self.assertEqual(report["new_in_client_stage"], ["collection-stories"])
                    self.assertEqual(report["client_stage_gets_to_previously_reached_pages"], 1)
                    self.assertEqual(report["first_document_on_previously_fetched_pages"], ["home"])
                    self.assertEqual(report["requested_in_both_stages"], ["home"])
                    self.assertEqual(report["first_stage_only"], ["visit"])
                    self.assertEqual(report["second_stage"]["documents"], ["collection-stories", "home"])
                    self.assertEqual(report["receipts"]["first_receipts_in_final_export"], len(retained))
                    self.assertEqual(report["receipts"]["second_receipts_in_final_export"], 2)
                    self.assertEqual(report["union_http"], ["collection-stories", "home", "visit"])

    def test_the_client_stage_is_every_arrival_the_checkpoint_did_not_hold_from_either_origin(self):
        # The site lists arrivals by origin, so the second stage is not the tail of the list.
        with museum_site() as site:
            museum, catalog = (site._servers[name] for name in BOTH)
            exchange(museum, "/")
            exchange(catalog, "/")
            exchange(catalog, "/stories/")
            first = site.arrivals()
            exchange(museum, "/visit", headers={"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"})
            exchange(museum, "/", headers={"Sec-Fetch-Mode": "cors"})
            exchange(catalog, "/", headers={"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"})
            arrivals = site.arrivals()
            later = later_arrivals(first, arrivals)
            self.assertEqual([(origin, row.path) for origin, row in later],
                             [("museum", "/visit"), ("museum", "/"), ("collection", "/")])
            self.assertEqual(request_kinds(later), {"navigate": 2, "cors": 1, "none": 0, "other": 0})
            # Slicing by position would have counted a first-stage collection request instead.
            self.assertNotEqual(request_kinds(arrivals[len(first):]), request_kinds(later))
            self.assertEqual(later_arrivals(arrivals, arrivals), [])

    def test_repeat_document_requests_only_add_evidence_once_for_previously_http_only_pages(self):
        with museum_site() as site:
            museum = site._servers["museum"]
            first = [exchange(museum, "/", headers=DOC), exchange(museum, "/visit")]
            checkpoint = verify_checkpoint(first, site, site.arrivals(), BOTH, False)
            second = [exchange(museum, path, headers=DOC) for path in ("/", "/visit", "/visit", "/learning/")]
            report = grade_final(checkpoint, second, site, site.arrivals(), BOTH, False)
            self.assertEqual(report["client_stage_gets_to_previously_reached_pages"], 3)
            self.assertEqual(report["first_document_on_previously_fetched_pages"], ["visit"])
            self.assertEqual(report["new_in_client_stage"], ["learning"])

    def test_malformed_final_response_shapes_fail_with_an_evidence_error(self):
        with museum_site() as site:
            museum = site._servers["museum"]
            first = exchange(museum, "/")
            checkpoint = verify_checkpoint([first], site, site.arrivals(), BOTH, False)
            fresh = exchange(museum, "/", headers=DOC)
            for invalid in (None, [], 0, "bad", {}, {"response": None}, {"response": []}):
                with self.subTest(invalid=invalid), self.assertRaisesRegex(EvidenceError, "^invalid_har$"):
                    grade_final(checkpoint, [fresh, invalid], site, site.arrivals(), BOTH, False)

    def test_a_missing_revisit_cannot_be_filled_with_an_old_receipt_for_the_same_page(self):
        with museum_site() as site:
            museum = site._servers["museum"]
            before = exchange(museum, "/")
            checkpoint = verify_checkpoint([before], site, site.arrivals(), BOTH, False)
            exchange(museum, "/", headers=DOC)
            for final in ([before], [seed(site.base)], []):
                with self.subTest(final=len(final)), self.assertRaisesRegex(EvidenceError, "missing_exported_exchange") as caught:
                    grade_final(checkpoint, final, site, site.arrivals(), BOTH, False)
                self.assertEqual(caught.exception.details["second_stage_receipts"], 1)
                self.assertEqual(caught.exception.details["second_receipts_in_final_export"], 0)

    def test_rejects_duplicate_changed_or_unrelated_entries_and_changed_origin_ledger(self):
        with museum_site() as site:
            museum = site._servers["museum"]
            before = exchange(museum, "/")
            checkpoint = verify_checkpoint([before], site, site.arrivals(), BOTH, False)
            new = exchange(museum, "/visit", headers=DOC)
            altered = deepcopy(before)
            altered["request"]["url"] = site.base + "/visit"
            for final in ([new, before, before], [new, altered], [new, new], [new, seed(site.base + "/unrelated")]):
                with self.subTest(final=len(final)), self.assertRaises(EvidenceError):
                    grade_final(checkpoint, final, site, site.arrivals(), BOTH, False)
            with self.assertRaisesRegex(EvidenceError, "origin_log_changed"):
                grade_final(checkpoint, [new], site, site.arrivals()[1:], BOTH, False)

    def test_no_browser_document_is_inconclusive(self):
        with museum_site() as site:
            museum = site._servers["museum"]
            home = exchange(museum, "/")
            checkpoint = verify_checkpoint([home], site, site.arrivals(), BOTH, False)
            visit = exchange(museum, "/visit")
            with self.assertRaisesRegex(EvidenceError, "no_new_client_document_receipt"):
                grade_final(checkpoint, [home, visit], site, site.arrivals(), BOTH, False)

    def test_outside_origin_and_disconnected_arrivals_fail_even_when_hidden_from_final_export(self):
        for target, scope, control, reason in (
            ("/", ("museum",), False, "out_of_scope_request"),
            ("/objects/tide-block", BOTH, True, "disconnected_route_requested"),
        ):
            with self.subTest(reason=reason), museum_site(omit_object_link=control) as site:
                home = exchange(site._servers["museum"], "/")
                checkpoint = verify_checkpoint([home], site, site.arrivals(), scope, control)
                exchange(site._servers["collection"], target, method="HEAD")
                with self.assertRaisesRegex(EvidenceError, reason):
                    grade_final(checkpoint, [home], site, site.arrivals(), scope, control)

    def test_checkpoint_gate_opens_only_after_the_first_export_matches_the_fixture(self):
        with museum_site() as site, TemporaryDirectory() as tmp:
            work = Path(tmp)
            entries = [exchange(site._servers["museum"], "/")]
            for rows in ([], [seed(site.base)], entries):
                (work / "before.har").write_text(json.dumps({"log": {"version": "1.2", "entries": rows}}))
                state = {}
                _wait_for_checkpoint(site, work, BOTH, False, OneAttempt(), state)
                self.assertEqual((work / "verified").exists(), rows == entries)
                self.assertEqual("checkpoint" in state, rows == entries)

    def test_interruptions_stop_the_gate_and_withhold_all_credit(self):
        for interruption, code, stop in ((KeyboardInterrupt(signal.SIGTERM), 143, "terminated"),
                                         (KeyboardInterrupt(), 130, "cancelled")):
            with self.subTest(code=code), patch.object(session, "_require_loopback"), \
                    patch.object(session, "launch_fixture_plan", side_effect=interruption):
                result = session.measure_session(Path("."), Path("firefox"))
                self.assertEqual((result["status"], result["runner_stop"], result["exit_code"]),
                                 ("incomplete", stop, code))
                self.assertEqual(result["control_hits"], [])
                self.assertNotIn("first_stage", result)
                self.assertNotIn("union_http", result)
                with patch.object(session, "measure_session", return_value=result), \
                        patch("sys.argv", ["museum", ".", "firefox"]), patch("builtins.print"):
                    self.assertEqual(session.main(), code)

    def test_chrome_drives_only_the_client_stage_and_reaches_the_launcher(self):
        with museum_site() as site, TemporaryDirectory() as tmp:
            for chrome, browser in ((False, "firefox-headless"), (True, "chrome-headless")):
                jobs = _plan_session(site, "both", Path(tmp), chrome)["jobs"]
                self.assertNotIn("browserId", jobs[0]["parameters"])
                self.assertEqual(jobs[3]["parameters"]["browserId"], browser)
        for chrome in (False, True):
            with self.subTest(chrome=chrome), patch.object(session, "_require_loopback"), \
                    patch.object(session, "launch_fixture_plan", side_effect=KeyboardInterrupt()) as launch:
                result = session.measure_session(Path("."), Path("browser"), chrome=chrome)
                self.assertIs(launch.call_args.kwargs["chrome"], chrome)
                self.assertEqual(result["browser"], "chrome" if chrome else "firefox")
                with patch.object(session, "measure_session", return_value=result) as measured, \
                        patch("sys.argv", ["museum", ".", "browser", *(["--chrome"] if chrome else [])]), \
                        patch("builtins.print"):
                    session.main()
                self.assertIs(measured.call_args.args[4], chrome)

    def test_shared_plan_has_one_seed_and_a_file_gate_between_fixed_jobs(self):
        with museum_site() as site, TemporaryDirectory() as tmp:
            plan = _plan_session(site, "both", Path(tmp))
            jobs = plan["jobs"]
            self.assertEqual([j["type"] for j in jobs], ["spider", "export", "delay", "spiderClient", "export"])
            self.assertEqual(plan["env"]["contexts"][0]["urls"], [site.base])
            self.assertEqual(jobs[0]["parameters"]["url"], site.base + "/")
            self.assertEqual(jobs[3]["parameters"]["url"], site.base + "/")
            self.assertEqual(jobs[2]["parameters"]["fileName"], str(Path(tmp) / "verified"))
