import copy
import hashlib
import itertools
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest

from test_wirezap_cli import ROOT, assessment
from test_wirezap_comparison import bind
from test_wirezap_draft import run_draft
from test_wirezap_har import archive, entry, record_for
from tools.wirezap.assessment import MAX_INPUT_BYTES, report_from_record
from tools.wirezap.review import append_review, read_review
from tools.wirezap.review_evidence import evidence_status


class ReviewEvidenceTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.record_path = self.folder / "private-assessment-canary"
        self.har_path = self.folder / "private-capture-canary"
        self.edit = {"decision": "dismissed", "reason": "private-reason-canary",
                     "author": "private-author-canary", "expected_revision": 0}

    def save(self, record, har=None):
        self.raw = json.dumps(record).encode()
        self.finding = report_from_record(record, har=har)["findings"][0]["finding_id"]
        self.file = self.folder / f"{self.finding}.1.json"
        self.record_path.write_bytes(self.raw)
        if har is not None:
            self.har_path.write_bytes(har)
        append_review(self.folder, self.raw, self.finding, self.edit, har)

    def inspect(self, *args):
        return subprocess.run([sys.executable, "-m", "tools.wirezap.review_evidence",
                               self.file, *args], cwd=ROOT, capture_output=True, timeout=5)

    def draft(self, raw, *args):
        return run_draft(raw, "--finding", self.finding, "--review", self.file, *args)

    def test_reopening_all_pairs_of_assessment_and_capture_states(self):
        har = archive(entry())
        self.save(record_for(har), har)
        original = self.file.read_bytes()
        changed = self.folder / "private-changed-canary"
        changed.write_bytes(b"changed")
        for_record = {"matches": self.record_path, "changed": changed, "unreadable": self.folder,
                      "missing": self.folder / "private-lost-canary", "not_supplied": None}
        for_har = {**for_record, "matches": self.har_path}
        for (a, record), (b, capture) in itertools.product(for_record.items(), for_har.items()):
            with self.subTest(assessment=a, har=b):
                args = []
                if record:
                    args.extend(["--record", record])
                if capture:
                    args.extend(["--har", capture])
                result = self.inspect(*args)
                self.assertEqual(result.returncode, 0 if a == b == "matches" else 3, result.stderr)
                self.assertEqual(result.stderr, b"")
                self.assertEqual(json.loads(result.stdout), {
                    "schema_version": 1, "revision": 1, "decision": "dismissed",
                    "evidence": {"assessment": a, "har": b}, "history": "linked",
                    "review_sha256": hashlib.sha256(original).hexdigest(),
                })
        self.record_path.unlink()
        self.har_path.unlink()
        result = self.inspect("--record", self.record_path, "--har", self.har_path)
        self.assertEqual(json.loads(result.stdout)["evidence"], {"assessment": "missing", "har": "missing"})
        self.assertEqual(self.file.read_bytes(), original)

    def test_cannot_append_to_a_damaged_or_misfiled_predecessor(self):
        self.save(assessment())
        original = json.loads(self.file.read_bytes())
        for previous in (b"", b"{}", json.dumps({**original, "revision": 2}).encode(),
                         json.dumps({**original, "project_id": "other-project"}).encode()):
            with self.subTest(previous=previous):
                self.file.write_bytes(previous)
                with self.assertRaises(ValueError):
                    append_review(self.folder, self.raw, self.finding, {**self.edit, "expected_revision": 1})
                self.assertFalse((self.folder / f"{self.finding}.2.json").exists())
                self.assertEqual(self.file.read_bytes(), previous)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires named pipes")
    def test_retry_with_a_nonregular_revision_returns_promptly(self):
        self.save(assessment())
        self.file.unlink()
        os.mkfifo(self.file)
        result = subprocess.run(
            [sys.executable, "-m", "tools.wirezap.review", self.record_path, "--directory",
             self.folder, "--finding", self.finding], cwd=ROOT, input=json.dumps(self.edit).encode(),
            capture_output=True, timeout=3,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertNotIn(b"canary", result.stderr)

    @unittest.skipUnless(os.name == "posix", "requires unprivileged symbolic links")
    def test_numbered_history_cannot_be_backed_by_an_external_file(self):
        self.save(assessment())
        external = self.folder / "moved.json"
        self.file.rename(external)
        self.file.symlink_to(external)
        for previous in (0, 1):
            with self.subTest(previous=previous), self.assertRaises(OSError):
                append_review(self.folder, self.raw, self.finding, {**self.edit, "expected_revision": previous})
        self.assertFalse((self.folder / f"{self.finding}.2.json").exists())

    def test_manual_review_oversize_evidence_and_unexpected_capture(self):
        self.save(assessment())
        result = self.inspect("--record", self.record_path)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout)["evidence"]["har"], "not_recorded")
        self.record_path.write_bytes(b" " * (MAX_INPUT_BYTES + 1))
        result = self.inspect("--record", self.record_path)
        self.assertEqual(result.returncode, 3)
        self.assertEqual(json.loads(result.stdout)["evidence"]["assessment"], "changed")
        result = self.inspect("--har", self.har_path)
        self.assertEqual((result.returncode, result.stdout), (1, b""))
        self.assertNotIn(b"canary", result.stderr)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires named pipes")
    def test_evidence_and_review_named_pipes_return_without_waiting_for_a_writer(self):
        self.save(assessment())
        self.record_path.unlink()
        os.mkfifo(self.record_path)
        result = self.inspect("--record", self.record_path)
        self.assertEqual(result.returncode, 3)
        self.assertEqual(json.loads(result.stdout)["evidence"]["assessment"], "unreadable")
        self.file.unlink()
        os.mkfifo(self.file)
        self.assertEqual(self.inspect().returncode, 1)

    def test_bad_history_is_refused_before_output(self):
        self.save(assessment())
        saved = self.file.read_bytes()
        valid = json.loads(saved)
        for key, bad in (("schema_version", True), ("revision", True), ("revision", 2),
                         ("expected_revision", False), ("expected_revision", -1),
                         ("decision", []), ("decision", "<private-canary>"), ("reason", " "),
                         ("assessment_sha256", [1]), ("har_sha256", None),
                         ("assessment_id", "other"), ("finding_id", "wz1-" + "e" * 64),
                         ("project_id", {}), ("author", []), ("unknown", None),
                         ("schema_version", 1), ("schema_version", 3), ("previous_sha256", "0" * 64),
                         ("previous_sha256", "A" * 64), ("previous_sha256", 0)):
            with self.subTest(field=key, bad=bad):
                self.file.write_text(json.dumps({**valid, key: bad}), encoding="utf-8")
                with self.assertRaises(ValueError):
                    read_review(self.file)
        for raw in (b"[" * 2000, b"[]", b"\xff", b" " * 65537,
                    saved.replace(b'"revision": 1', b'"revision": 2, "revision": 1')):
            self.file.write_bytes(raw)
            result = self.inspect("--record", self.record_path)
            self.assertEqual((result.returncode, result.stdout), (1, b""))
            self.assertNotIn(b"canary", result.stderr)
            self.assertNotIn(b"Traceback", result.stderr)
        self.file = self.folder / ".wirezap-temporary"
        self.file.write_bytes(saved)
        self.assertEqual(self.inspect().returncode, 1)

    def test_team_draft_binds_role_run_finding_and_exact_bytes(self):
        record = assessment()
        record["comparison_context"] = {"role_id": "billing", "environment_id": "qa", "policy_id": "p"}
        self.save(record)
        baseline = self.draft(self.raw)
        self.assertEqual(baseline.returncode, 0, baseline.stderr)
        self.assertIn(b"checks reproduced the finding", baseline.stdout)
        anchor = hashlib.sha256(self.file.read_bytes()).hexdigest().encode()
        self.assertIn(b"Analyst decision at revision 1: dismissed. Review SHA-256: " + anchor + b".",
                      baseline.stdout)
        self.assertNotIn(b"canary", baseline.stdout)
        changed_role = copy.deepcopy(record)
        changed_role["comparison_context"]["role_id"] = "operator"
        other_run = bind(copy.deepcopy(record), run_id="other-run")
        for candidate in (changed_role, other_run):
            self.assertEqual(report_from_record(candidate)["findings"][0]["finding_id"], self.finding)
        for raw in (json.dumps(changed_role).encode(), json.dumps(other_run).encode(), self.raw + b" "):
            result = self.draft(raw)
            self.assertEqual((result.returncode, result.stdout), (1, b""))
            self.assertNotIn(b"canary", result.stderr)
        other_finding = {**record["findings"][0], "route_id": "different"}
        record["findings"].append(other_finding)
        self.file.unlink()
        self.save(record)
        other_id = report_from_record(record)["findings"][1]["finding_id"]
        result = run_draft(self.raw, "--finding", other_id, "--review", self.file)
        self.assertEqual((result.returncode, result.stdout), (1, b""))

    def test_selected_revision_keeps_automated_limits_and_private_fields_out_of_exports(self):
        har = archive(entry())
        record = record_for(har)
        record["findings"][0]["evidence_checks"]["rule_executed"] = False
        self.save(record, har)
        first = self.file
        second_edit = {**self.edit, "expected_revision": 1, "decision": "confirmed"}
        append_review(self.folder, self.raw, self.finding, second_edit, har)
        for revision, decision in ((1, "dismissed"), (2, "confirmed")):
            self.file = self.folder / f"{self.finding}.{revision}.json"
            result = self.draft(b"", self.record_path, "--har", self.har_path)
            self.assertEqual(result.returncode, 3, result.stderr)
            self.assertIn(b"checks were inconclusive", result.stdout)
            self.assertIn(f"revision {revision}: {decision}.".encode(), result.stdout)
            self.assertNotIn(b"canary", result.stdout)
        self.file = first
        result = self.draft(self.raw, "--har", self.har_path, "--share-to", self.folder)
        self.assertEqual((result.returncode, result.stdout), (2, b""))
        self.assertFalse(list(self.folder.glob("*.zip")))
        saved = json.loads(first.read_bytes())
        for key, wrong in (("har_sha256", "f" * 64), ("assessment_id", "wza1-" + "f" * 64),
                           ("project_id", "other")):
            first.write_text(json.dumps({**saved, key: wrong}), encoding="utf-8")
            result = self.draft(self.raw, "--har", self.har_path)
            self.assertEqual((result.returncode, result.stdout), (1, b""))
        del saved["har_sha256"]
        first.write_text(json.dumps(saved), encoding="utf-8")
        self.assertEqual(self.draft(self.raw, "--har", self.har_path).returncode, 1)

    def test_largest_legacy_reason_round_trips_without_exposure(self):
        self.edit["reason"] = "\U0001f512" * 4096
        self.save(assessment())
        result = self.inspect("--record", self.record_path)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertLess(len(result.stdout), 512)
        self.assertNotIn("\U0001f512".encode(), result.stdout)
        self.assertNotIn(b"\\ud83d", result.stdout)
        self.assertEqual(self.draft(self.raw).returncode, 0)

    def test_history_saved_with_a_lone_surrogate_still_reads(self):
        """Earlier versions accepted an escaped lone surrogate in a reason; new decisions refuse it."""
        self.save(assessment())
        saved = json.loads(self.file.read_bytes())
        saved["reason"] = "\ud800 private-reason-canary"
        self.file.write_bytes((json.dumps(saved, indent=2, sort_keys=True) + "\n").encode("ascii"))
        self.assertEqual(read_review(self.file)["reason"], saved["reason"])
        result = self.inspect("--record", self.record_path)
        self.assertEqual((result.returncode, result.stderr), (0, b""))
        self.assertEqual(self.draft(self.raw).returncode, 0)
        self.assertEqual(append_review(self.folder, self.raw, self.finding,
                                       {**self.edit, "expected_revision": 1}), 2)
        with self.assertRaisesRegex(ValueError, "Lone surrogate"):
            append_review(self.folder, self.raw, self.finding,
                          {**self.edit, "reason": "\udc00", "expected_revision": 2})

    def chain(self, count):
        """Save revisions 1..count and return their paths."""
        self.save(assessment())
        for revision in range(2, count + 1):
            edit = {**self.edit, "reason": f"private-reason-canary {revision}", "expected_revision": revision - 1}
            self.assertEqual(append_review(self.folder, self.raw, self.finding, edit), revision)
        return [self.folder / f"{self.finding}.{revision}.json" for revision in range(1, count + 1)]

    def history(self, path):
        result = self.inspect("--record", self.record_path) if path == self.file else subprocess.run(
            [sys.executable, "-m", "tools.wirezap.review_evidence", path, "--record", self.record_path],
            cwd=ROOT, capture_output=True, timeout=5)
        self.assertEqual(result.stderr, b"")
        output = json.loads(result.stdout)
        self.assertEqual(output["review_sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
        return result.returncode, output["history"]

    def test_each_entry_links_to_the_exact_bytes_of_the_one_before(self):
        paths = self.chain(3)
        entries = [json.loads(path.read_bytes()) for path in paths]
        self.assertEqual([entry["schema_version"] for entry in entries], [2, 2, 2])
        self.assertEqual([entry["previous_sha256"] for entry in entries],
                         [None, *(hashlib.sha256(path.read_bytes()).hexdigest() for path in paths[:2])])
        for path in paths:
            self.assertEqual(self.history(path), (0, "linked"))
        anchor = hashlib.sha256(paths[2].read_bytes()).hexdigest()
        result = run_draft(self.raw, "--finding", self.finding, "--review", paths[2])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"revision 3: dismissed. Review SHA-256: {anchor}.".encode(), result.stdout)
        # An identical retry still returns its revision: its link is computed from the same bytes.
        retry = {**self.edit, "reason": "private-reason-canary 3", "expected_revision": 2}
        self.assertEqual(append_review(self.folder, self.raw, self.finding, retry), 3)
        self.assertEqual(hashlib.sha256(paths[2].read_bytes()).hexdigest(), anchor)

    def test_a_changed_or_lost_earlier_entry_breaks_every_later_link(self):
        paths = self.chain(3)
        first = paths[0].read_bytes()
        rewritten = json.loads(first)
        rewritten["decision"] = "confirmed"
        # A valid rewrite of revision 1 is caught from revisions 2 and 3, not from revision 1 itself.
        for damaged, status in ((json.dumps(rewritten, indent=2, sort_keys=True).encode() + b"\n", "changed"),
                                (first + b" ", "changed"), (b"{}", "changed"), (None, "missing")):
            with self.subTest(status=status, damaged=damaged and damaged[:8]):
                paths[0].unlink(missing_ok=True)
                if damaged is not None:
                    paths[0].write_bytes(damaged)
                self.assertEqual(self.history(paths[2]), (3, status))
                self.assertEqual(self.history(paths[1]), (3, status))
                result = run_draft(self.raw, "--finding", self.finding, "--review", paths[2])
                self.assertEqual((result.returncode, result.stdout), (1, b""))
                with self.assertRaisesRegex(ValueError, "history has changed"):
                    append_review(self.folder, self.raw, self.finding, {**self.edit, "expected_revision": 3})
                self.assertFalse((self.folder / f"{self.finding}.4.json").exists())
        paths[0].mkdir()
        self.assertEqual(self.history(paths[2]), (3, "unreadable"))
        paths[0].rmdir()
        paths[0].write_bytes(first)
        self.assertEqual(self.history(paths[2]), (0, "linked"))
        # Someone who rewrites every entry produces a consistent chain, but a new anchor.
        anchor = hashlib.sha256(paths[2].read_bytes()).hexdigest()
        previous = None
        for path in paths:
            entry = json.loads(path.read_bytes())
            entry.update(decision="confirmed", previous_sha256=previous)
            path.write_bytes(json.dumps(entry, indent=2, sort_keys=True).encode() + b"\n")
            previous = hashlib.sha256(path.read_bytes()).hexdigest()
        self.assertEqual(self.history(paths[2]), (0, "linked"))
        self.assertNotEqual(previous, anchor)
        # A consistent chain must also stay within one project.
        previous, project = None, json.loads(self.raw)["project_id"]
        for path, project in zip(paths, ("other-project", project, project)):
            entry = json.loads(path.read_bytes())
            entry.update(project_id=project, previous_sha256=previous)
            path.write_bytes(json.dumps(entry, indent=2, sort_keys=True).encode() + b"\n")
            previous = hashlib.sha256(path.read_bytes()).hexdigest()
        self.assertEqual(self.history(paths[2]), (3, "changed"))

    def test_entries_saved_before_links_stay_readable(self):
        self.save(assessment())
        legacy = json.loads(self.file.read_bytes())
        del legacy["previous_sha256"]
        legacy["schema_version"] = 1
        # Compact JSON: the link must cover the stored bytes, not a re-encoding of the entry.
        self.file.write_bytes(json.dumps(legacy).encode())
        self.assertEqual(self.history(self.file), (0, "unlinked"))
        self.assertEqual(append_review(self.folder, self.raw, self.finding, {**self.edit, "expected_revision": 1}), 2)
        second = self.folder / f"{self.finding}.2.json"
        self.assertEqual(json.loads(second.read_bytes())["previous_sha256"],
                         hashlib.sha256(self.file.read_bytes()).hexdigest())
        self.assertEqual(self.history(second), (0, "unlinked"))
        self.assertEqual(run_draft(self.raw, "--finding", self.finding, "--review", second).returncode, 0)
        self.file.write_bytes(self.file.read_bytes().replace(b"dismissed", b"confirmed"))
        self.assertEqual(self.history(second), (3, "changed"))
        # A version-1 entry cannot carry a link, and a version-2 entry must carry the right kind.
        for schema, revision, link in ((1, 1, None), (2, 1, "0" * 64), (2, 2, None)):
            with self.subTest(schema=schema, revision=revision, link=link):
                bad = {**legacy, "schema_version": schema, "revision": revision,
                       "expected_revision": revision - 1, "previous_sha256": link}
                path = self.folder / f"{self.finding}.{revision}.json"
                path.write_text(json.dumps(bad), encoding="utf-8")
                with self.assertRaises(ValueError):
                    read_review(path)

    def test_seeded_binary_retention_checks_against_byte_equality(self):
        rng = random.Random(4729)
        for index in range(1024):
            original = rng.randbytes(rng.randrange(1, 1025))
            offset = rng.randrange(len(original))
            candidates = (original, original[:offset], original + b"\x00",
                          original[:offset] + bytes([original[offset] ^ 1]) + original[offset+1:])
            supplied = candidates[index % len(candidates)]
            self.har_path.write_bytes(supplied)
            actual = evidence_status(self.har_path, hashlib.sha256(original).hexdigest(), 1024)
            self.assertEqual(actual, "matches" if supplied == original else "changed", index)
