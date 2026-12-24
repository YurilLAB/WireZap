import copy
import hashlib
from itertools import product
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile

from tools.wirezap.browser_map import MAX_BYTES, MAX_EVENTS, MAX_STATES, evaluate_browser_map, summarize


ROOT = Path(__file__).resolve().parents[1]
PROTECTED = "private-member"
TAB = "private-tab"
FIRST = {"location_id": "private-shell", "condition_id": "private-overview"}
SECOND = {"location_id": "private-shell", "condition_id": "private-details"}
INVENTORY = {
    "schema_version": 1, "run_id": "private-run", "context_id": "private-context",
    "tab_id": TAB, "role_id": PROTECTED, "states": [FIRST, SECOND],
}
IDENTITY = {"kind": "identity", "role_id": PROTECTED, "verified": True}
NAV = {"kind": "navigation", "location_id": FIRST["location_id"], "navigation_id": "private-nav", "in_scope": True}
VISIBLE = {
    "kind": "visible", **FIRST, "navigation_id": NAV["navigation_id"], "document_visible": True,
    "element_visible": True, "in_viewport": True, "role_id": PROTECTED, "identity_verified": True,
}


def records(events, inventory=None):
    inventory = json.dumps(INVENTORY if inventory is None else inventory).encode()
    capture = {
        "schema_version": 1, "inventory_sha256": hashlib.sha256(inventory).hexdigest(),
        "run_id": "private-run", "context_id": "private-context", "stop_reason": "exhausted",
        "event_count": len(events),
        "events": [{"seq": i, "tab_id": TAB, **e} for i, e in enumerate(events, 1)],
    }
    return inventory, capture


def run(events, *, inventory=None, **controls):
    raw, capture = records(events, inventory)
    return summarize(raw, json.dumps({**capture, **controls}).encode())


class BrowserMapTests(unittest.TestCase):
    def test_recorded_lone_surrogates_outside_the_used_fields_are_kept(self):
        """A browser recorder can copy an unpaired surrogate from a page; identifiers still reject it."""
        events = [IDENTITY, NAV, VISIBLE, {**VISIBLE, **SECOND}]
        expected = run(events)
        raw, capture = records(events)
        capture["events"][0]["page_title"] = "\ud800 private-title"
        encoded = json.dumps(capture).encode()
        self.assertIn(b"\\ud800", encoded)
        self.assertEqual(summarize(raw, encoded), expected)
        capture["events"][0]["role_id"] = PROTECTED + "\ud800"
        with self.assertRaises(ValueError):
            summarize(raw, json.dumps(capture).encode())

    def test_distinct_states_at_the_same_location(self):
        events = [
            IDENTITY, {"kind": "reference", "location_id": FIRST["location_id"], "in_scope": True},
            {"kind": "response", "location_id": FIRST["location_id"], "in_scope": True, "status": 404},
            NAV, VISIBLE, VISIBLE,
        ]
        before = run(events)
        self.assertEqual(before["locations"], {"expected": 1, "referenced": 1, "with_http_response": 1, "navigated": 1})
        self.assertEqual(before["states"], {"expected": 2, "visible": 1, "unverified": 1})
        self.assertEqual(before["status"], "incomplete")
        self.assertEqual(run(events + [{**VISIBLE, **SECOND}])["status"], "complete")

    def test_each_visibility_and_binding_prerequisite_is_independently_necessary(self):
        for bits in product((False, True), repeat=8):
            role, scoped, tab, nav, doc, elem, viewport, contemporaneous = bits
            with self.subTest(bits=bits):
                report = run([
                    {**IDENTITY, "verified": role}, {**NAV, "in_scope": scoped},
                    {**VISIBLE, "tab_id": TAB if tab else "other", "navigation_id": "private-nav" if nav else "stale",
                     "document_visible": doc, "element_visible": elem, "in_viewport": viewport,
                     "identity_verified": contemporaneous},
                ])
                self.assertEqual(report["states"]["visible"], int(all(bits)))
        for replacement in ({"role_id": "other"}, {"location_id": "other"}, {"condition_id": "other"}):
            self.assertEqual(run([IDENTITY, NAV, {**VISIBLE, **replacement}])["states"]["visible"], 0)

    def test_logout_wrong_role_other_tab_and_navigation_do_not_supply_a_witness(self):
        cases = [
            [IDENTITY, NAV, {**IDENTITY, "verified": False}, VISIBLE],
            [IDENTITY, NAV, {**IDENTITY, "role_id": "wrong"}, VISIBLE],
            [IDENTITY, NAV, {**NAV, "navigation_id": "next", "in_scope": False}, VISIBLE],
            [IDENTITY, NAV, {**NAV, "navigation_id": "next", "location_id": "elsewhere"}, VISIBLE],
            [IDENTITY, {**NAV, "tab_id": "other"}, VISIBLE],
            [{**IDENTITY, "tab_id": "other"}, NAV, VISIBLE],
            [IDENTITY, NAV, {**IDENTITY, "verified": False}, IDENTITY, VISIBLE],
            [IDENTITY, NAV, {**VISIBLE, "role_id": "wrong"}, VISIBLE],
            [IDENTITY, NAV, {**VISIBLE, "identity_verified": False}, VISIBLE],
        ]
        for events in cases:
            with self.subTest(events=events):
                self.assertEqual(run(events)["states"]["visible"], 0)

    def test_current_unlisted_page_can_establish_identity_loss_without_adding_coverage(self):
        complete = [IDENTITY, NAV, VISIBLE, {**VISIBLE, **SECOND}]
        sign_in = {**NAV, "location_id": "sign-in", "navigation_id": "expired"}
        observed = {**VISIBLE, "location_id": "sign-in", "navigation_id": "expired"}
        expected_locations = run(complete)["locations"]
        for failure in ({"identity_verified": False}, {"role_id": "wrong"}):
            lost = {**observed, **failure}
            with self.subTest(failure=failure):
                report = run([*complete, sign_in, lost])
                self.assertEqual(report["status"], "incomplete")
                self.assertEqual(report["reasons"], ["final_identity_unverified"])
                self.assertEqual(report["states"]["visible"], 2)
                self.assertEqual(report["locations"], expected_locations)
                for control in (
                    [{**sign_in, "in_scope": False}, lost],
                    [sign_in, {**lost, "navigation_id": "stale"}],
                    [sign_in, {**lost, "tab_id": "other"}],
                    [sign_in, {**lost, "location_id": "different"}],
                ):
                    self.assertEqual(run([*complete, *control])["status"], "complete")
                first_only = [IDENTITY, NAV, VISIBLE, sign_in, lost, IDENTITY]
                renewed = {**NAV, "navigation_id": "renewed"}
                second_visible = {**VISIBLE, **SECOND, "navigation_id": "renewed"}
                self.assertEqual(run([*first_only, second_visible])["states"]["visible"], 1)
                self.assertEqual(run([*first_only, renewed, second_visible])["status"], "complete")

    def test_capture_completion_and_inventory_reliability(self):
        events = [IDENTITY, NAV, VISIBLE, {**VISIBLE, **SECOND}]
        for stop in ("time_limit", "cancelled", "error", "observer_lost"):
            result = run(events, stop_reason=stop)
            self.assertEqual(result["status"], "incomplete")
            self.assertEqual(result["reasons"], [stop])
            self.assertEqual(result["states"]["visible"], 2)
        expired = run(events + [{**IDENTITY, "verified": False}])
        self.assertEqual(expired["reasons"], ["final_identity_unverified"])
        self.assertEqual(run([], inventory={**INVENTORY, "states": []})["status"], "incomplete")
        with self.assertRaises(ValueError):
            run(events, inventory={**INVENTORY, "states": [FIRST, FIRST]})

    def test_retransmissions_idempotent_gaps_conflicts_and_context_rejected(self):
        raw, clean = records([IDENTITY, NAV, VISIBLE])
        replay = copy.deepcopy(clean)
        replay["events"].extend(reversed(clean["events"]))
        self.assertEqual(summarize(raw, json.dumps(clean).encode()), summarize(raw, json.dumps(replay).encode()))
        for mutation in (
            {"events": clean["events"][:-1]}, {"events": clean["events"][::-1]},
            {"events": clean["events"] + [{**clean["events"][-1], "element_visible": False}]},
            {"events": [{**clean["events"][0], "run_id": "private-other"}, *clean["events"][1:]]},
            {"events": [{**clean["events"][0], "context_id": "private-other"}, *clean["events"][1:]]},
            {"events": [{**clean["events"][0], "verified": 1}, *clean["events"][1:]]},
            {"event_count": True}, {"run_id": "private-other"}, {"context_id": "private-other"},
            {"inventory_sha256": "bad"},
        ):
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                summarize(raw, json.dumps({**clean, **mutation}).encode())
        with self.assertRaises(ValueError):
            run([IDENTITY, NAV, NAV])
        with self.assertRaises(ValueError):
            summarize(raw + b" ", json.dumps(clean).encode())

    def test_nested_duplicate_fields_and_oversized_inputs_are_rejected(self):
        raw, c = records([IDENTITY])
        capture = json.dumps(c).encode()
        for value in (capture.replace(b'"verified": true', b'"verified": false, "verified": true'),
                      b" " * (MAX_BYTES + 1)):
            with self.assertRaises(ValueError):
                summarize(raw, value)

    def test_inventory_and_event_bounds_include_the_declared_maximum(self):
        states = [{"location_id": f"loc-{i}", "condition_id": "heading"} for i in range(MAX_STATES)]
        raw, capture = records([IDENTITY], {**INVENTORY, "states": states})
        capture["events"] *= MAX_EVENTS
        result = summarize(raw, json.dumps(capture).encode())
        self.assertEqual(result["states"]["expected"], MAX_STATES)
        self.assertEqual(result["states"]["visible"], 0)
        capture["events"].append(capture["events"][0])
        with self.assertRaises(ValueError):
            summarize(raw, json.dumps(capture).encode())
        with self.assertRaises(ValueError):
            run([], inventory={**INVENTORY, "states": [*states, FIRST]})

    def test_private_diagnostics_bind_conditions_and_preserve_public_output(self):
        third = {"location_id": "private-other", "condition_id": "private-third"}
        events = [
            IDENTITY, {"kind": "response", "location_id": FIRST["location_id"], "in_scope": True, "status": 404},
            {"kind": "reference", "location_id": third["location_id"], "in_scope": True},
            NAV, {**VISIBLE, "in_viewport": False}, VISIBLE, {**VISIBLE, "element_visible": False},
            {**VISIBLE, **SECOND, "element_visible": False}, {**VISIBLE, **SECOND, "in_viewport": False},
            {**VISIBLE, **SECOND, "navigation_id": "stale", "document_visible": False},
            {**VISIBLE, **SECOND, "tab_id": "other", "document_visible": False},
            {**VISIBLE, **SECOND, "role_id": "other", "document_visible": False},
            {**VISIBLE, **SECOND, "document_visible": False},
        ]
        raw, capture = records(events, {**INVENTORY, "states": [third, SECOND, FIRST]})
        encoded = json.dumps(capture).encode()
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            inv, cap, diagnostic = root / "inventory", root / "capture", root / "private-detail"
            inv.write_bytes(raw)
            cap.write_bytes(encoded)
            cmd = [sys.executable, "-m", "tools.wirezap.browser_map", str(inv), str(cap)]
            args = [*cmd, "--state-diagnostics", str(diagnostic)]
            def invoke(*arguments):
                return subprocess.run(arguments, cwd=ROOT, capture_output=True)
            plain = invoke(*cmd)
            actual = invoke(*args)
            self.assertEqual((actual.returncode, actual.stdout, actual.stderr), (3, plain.stdout, b""))
            self.assertNotIn(b"private", actual.stdout)
            saved = diagnostic.read_bytes()
            data = json.loads(saved)
            self.assertEqual(data["inventory_sha256"], hashlib.sha256(raw).hexdigest())
            self.assertEqual(data["capture_sha256"], hashlib.sha256(encoded).hexdigest())
            self.assertEqual(data["states"], [
                {**third, "referenced": True, "with_http_response": False, "navigated": False,
                 "visible": False, "visibility_gaps": [], "location_visits": 0, "first_visible_on_visit": None},
                {**SECOND, "referenced": False, "with_http_response": True, "navigated": True,
                 "visible": False, "visibility_gaps": ["element_hidden", "outside_viewport"],
                 "location_visits": 1, "first_visible_on_visit": None},
                {**FIRST, "referenced": False, "with_http_response": True, "navigated": True,
                 "visible": True, "visibility_gaps": [], "location_visits": 1, "first_visible_on_visit": 1},
            ])
            if os.name == "posix":
                self.assertEqual(diagnostic.stat().st_mode & 0o777, 0o600)
            self.assertEqual(invoke(*args).returncode, 1)
            self.assertEqual(diagnostic.read_bytes(), saved)
            diagnostic.unlink()
            self.assertEqual(invoke(*args, "--share-to", tmp).returncode, 2)
            self.assertFalse((root / "wirezap-browser-states.zip").exists())
            cap.write_text(json.dumps({**capture, "events": capture["events"][:-1]}))
            invalid = invoke(*args)
            self.assertEqual((invalid.returncode, invalid.stdout), (1, b""))
            self.assertFalse(diagnostic.exists())

    def test_revisits_count_new_visible_information_in_the_intended_tab_and_role(self):
        events = [
            IDENTITY, NAV, VISIBLE, {**VISIBLE, **SECOND, "element_visible": False},
            {**NAV, "tab_id": "other", "navigation_id": "other-tab"},
            {**NAV, "navigation_id": "out", "in_scope": False},
            {**IDENTITY, "verified": False}, {**NAV, "navigation_id": "guest"},
            IDENTITY, {**NAV, "navigation_id": "return"},
            {**VISIBLE, **SECOND},  # delayed visibility event from the first visit
            {**VISIBLE, "navigation_id": "return"},
            {**VISIBLE, **SECOND, "navigation_id": "return"},
            {**NAV, "navigation_id": "third"}, {**VISIBLE, **SECOND, "navigation_id": "third"},
        ]
        raw, cap = records(events)
        cap["events"].extend(reversed(cap["events"]))
        cap["stop_reason"] = "time_limit"
        capture = json.dumps(cap).encode()
        report, diagnostics = evaluate_browser_map(raw, capture, include_diagnostics=True)
        self.assertEqual(report, summarize(raw, capture))
        self.assertEqual(report["reasons"], ["time_limit"])
        self.assertEqual(report["locations"]["navigated"], 1)
        self.assertEqual(report["states"]["visible"], 2)
        self.assertEqual([(row["location_visits"], row["first_visible_on_visit"])
                          for row in diagnostics["states"]], [(3, 1), (3, 2)])

    def test_cli_recipient_output_contains_counts_without_private_evidence(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            inv, cap = root / "private-inventory", root / "private-capture"
            raw, capture = records([IDENTITY, NAV, VISIBLE])
            inv.write_bytes(raw)
            cap.write_text(json.dumps(capture))
            cmd = [sys.executable, "-m", "tools.wirezap.browser_map", str(inv), str(cap)]
            plain = subprocess.run(cmd, cwd=ROOT, capture_output=True)
            self.assertEqual(plain.returncode, 3)
            self.assertNotIn(b"private", plain.stdout + plain.stderr)
            args = [*cmd, "--share-to", tmp]
            output = subprocess.run(args, cwd=ROOT, capture_output=True)
            self.assertEqual((output.returncode, output.stdout, output.stderr), (3, b"", b""))
            with ZipFile(root / "wirezap-browser-states.zip") as archive:
                self.assertEqual(archive.namelist(), ["report.json"])
                self.assertEqual(archive.read("report.json"), plain.stdout.replace(os.linesep.encode(), b"\n"))
                self.assertEqual(archive.getinfo("report.json").date_time, (1980, 1, 1, 0, 0, 0))
            cap.unlink()
            missing = subprocess.run(cmd, cwd=ROOT, capture_output=True)
            self.assertEqual((missing.returncode, missing.stdout), (1, b""))
            self.assertNotIn(b"private", missing.stderr)


if __name__ == "__main__":
    unittest.main()
