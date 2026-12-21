from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import unicodedata
import unittest
from unittest.mock import patch

from test_wirezap_cli import ROOT, assessment
from tools.wirezap.assessment import report_from_record
from tools.wirezap.review import RevisionConflict, append_review, read_review


def numbered(directory, finding):
    return sorted(int(path.name.split(".")[1]) for path in Path(directory).glob(f"{finding}.*.json"))


def race_once(gate, directory, raw, finding, edit, results):
    gate.wait(timeout=60)
    try:
        results.put((edit["author"], append_review(Path(directory), raw, finding, edit)))
    except RevisionConflict:
        results.put((edit["author"], "conflict"))


def append_until_accepted(gate, directory, raw, finding, author, count, results):
    """Read the latest revision and compare-and-swap the next one until enough are accepted."""
    gate.wait(timeout=60)
    accepted, conflicts = [], 0
    while len(accepted) < count:
        latest = max(numbered(directory, finding), default=0)
        edit = {"author": author, "decision": "needs_review",
                "reason": f"{author} decision {len(accepted)}", "expected_revision": latest}
        try:
            accepted.append(append_review(Path(directory), raw, finding, edit))
        except RevisionConflict:
            conflicts += 1
    results.put((author, accepted, conflicts))


class ReviewHistoryTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.record = self.folder / "assessment.json"
        data = assessment()
        self.raw = json.dumps(data).encode()
        self.record.write_bytes(self.raw)
        self.finding = report_from_record(data)["findings"][0]["finding_id"]
        self.args = [sys.executable, "-m", "tools.wirezap.review", str(self.record),
                     "--directory", str(self.folder), "--finding", self.finding]
        self.edit = {"author": "alice", "reason": "Reviewed local evidence",
                     "decision": "confirmed", "expected_revision": 0}

    def run_edit(self, edit):
        return subprocess.run(self.args, cwd=ROOT, input=json.dumps(edit).encode(),
                              capture_output=True, timeout=10)

    def test_competing_reviewers_restart_retry_and_reopen(self):
        edits = [self.edit, {**self.edit, "author": "bob", "decision": "dismissed"}]
        with ThreadPoolExecutor(2) as pool:
            codes = [r.returncode for r in pool.map(self.run_edit, edits)]
        self.assertEqual(sorted(codes), [0, 2])
        first = self.folder / f"{self.finding}.1.json"
        original = first.read_bytes()
        winner = edits[codes.index(0)]
        self.assertEqual(json.loads(original)["author"], winner["author"])
        self.assertEqual(self.run_edit(winner).returncode, 0)
        self.assertEqual(self.run_edit({**winner, "expected_revision": 1, "decision": "needs_review"}).returncode, 0)
        self.assertEqual(self.run_edit(winner).returncode, 0)
        self.assertEqual(first.read_bytes(), original)
        self.assertEqual(len(list(self.folder.glob(f"{self.finding}.*.json"))), 2)
        self.assertEqual(self.record.read_bytes(), self.raw)

    def test_process_exit_before_publication_and_retry(self):
        code = ("import os,runpy; os.link=lambda *a,**kw: os._exit(77); "
                "runpy.run_module('tools.wirezap.review',run_name='__main__')")
        result = subprocess.run([sys.executable, "-c", code, *self.args[3:]], cwd=ROOT,
                                input=json.dumps(self.edit).encode(), timeout=10)
        self.assertEqual(result.returncode, 77)
        self.assertFalse(list(self.folder.glob(f"{self.finding}.*.json")))
        self.assertEqual(self.run_edit(self.edit).returncode, 0)

    def test_bad_inputs_and_evidence_changes(self):
        for changes in ({"expected_revision": True}, {"decision": "bogus"}, {"reason": " "}):
            self.assertEqual(self.run_edit({**self.edit, **changes}).returncode, 1)
        self.assertEqual(self.run_edit({**self.edit, "expected_revision": 3}).returncode, 2)
        self.assertEqual(self.run_edit(self.edit).returncode, 0)
        self.record.write_bytes(self.raw + b"\n")
        self.assertEqual(self.run_edit(self.edit).returncode, 2)


class ReviewHistoryEdgeTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.folder = self.root / "private-reviews"
        self.folder.mkdir(mode=0o700)
        self.record = self.root / "assessment.json"
        data = assessment()
        self.raw = json.dumps(data).encode()
        self.record.write_bytes(self.raw)
        self.finding = report_from_record(data)["findings"][0]["finding_id"]
        self.edit = {"author": "alice", "reason": "Reviewed local evidence",
                     "decision": "confirmed", "expected_revision": 0}

    def run_edit(self, edit, directory=None, *, raw_input=None, prefix=()):
        stdin = json.dumps(edit).encode() if raw_input is None else raw_input
        command = list(prefix) or [sys.executable, "-m", "tools.wirezap.review"]
        return subprocess.run(
            [*command, str(self.record), "--directory", str(directory or self.folder),
             "--finding", self.finding], cwd=ROOT, input=stdin, capture_output=True, timeout=20)

    def crash_with(self, patch_code, edit):
        code = f"import os,runpy; {patch_code}; runpy.run_module('tools.wirezap.review',run_name='__main__')"
        return self.run_edit(edit, prefix=(sys.executable, "-c", code))

    def assert_history(self, revisions):
        self.assertEqual(numbered(self.folder, self.finding), revisions)
        for revision in revisions:
            entry = read_review(self.folder / f"{self.finding}.{revision}.json")
            self.assertEqual((entry["revision"], entry["expected_revision"]), (revision, revision - 1))

    def processes(self, target, jobs):
        context = multiprocessing.get_context("spawn")
        gate, results = context.Barrier(len(jobs)), context.Queue()
        workers = [context.Process(target=target, args=(gate, str(self.folder), self.raw, self.finding,
                                                        *job, results)) for job in jobs]
        for worker in workers:
            worker.start()
        collected = [results.get(timeout=120) for _ in workers]
        for worker in workers:
            worker.join(timeout=60)
            self.assertEqual(worker.exitcode, 0)
        return collected

    def test_eight_processes_racing_for_one_revision_leave_one_winner(self):
        edits = [{**self.edit, "author": f"reviewer-{index}", "reason": f"Reason {index}"} for index in range(8)]
        results = dict(self.processes(race_once, [(edit,) for edit in edits]))
        winners = [author for author, outcome in results.items() if outcome != "conflict"]
        self.assertEqual(len(winners), 1, results)
        self.assertEqual(results[winners[0]], 1)
        self.assert_history([1])
        stored = read_review(self.folder / f"{self.finding}.1.json")
        self.assertEqual(stored["author"], winners[0])
        self.assertEqual([path.name for path in self.folder.iterdir()], [f"{self.finding}.1.json"])

    def test_identical_retries_racing_produce_one_entry(self):
        results = self.processes(race_once, [(dict(self.edit),)] * 6)
        self.assertEqual([outcome for _, outcome in results], [1] * 6)
        self.assert_history([1])
        self.assertEqual(len(list(self.folder.iterdir())), 1)

    def test_compare_and_swap_loops_lose_no_accepted_decision(self):
        authors, count = [f"reviewer-{index}" for index in range(4)], 3
        results = self.processes(append_until_accepted, [(author, count) for author in authors])
        accepted = sorted(revision for _, revisions, _ in results for revision in revisions)
        self.assertEqual(accepted, list(range(1, len(authors) * count + 1)))
        self.assert_history(accepted)
        for author, revisions, _ in results:
            for index, revision in enumerate(revisions):
                entry = read_review(self.folder / f"{self.finding}.{revision}.json")
                self.assertEqual((entry["author"], entry["reason"]), (author, f"{author} decision {index}"))
            self.assertEqual(revisions, sorted(revisions))
        self.assertFalse([path for path in self.folder.iterdir() if path.name.startswith(".")])

    def test_crash_after_the_name_is_published_and_retry(self):
        result = self.crash_with(
            "real=os.link; os.link=lambda *a,**k: (real(*a,**k), os._exit(78))", self.edit)
        self.assertEqual(result.returncode, 78)
        leftovers = [path for path in self.folder.iterdir() if path.name.startswith(".wirezap-")]
        self.assertEqual(len(leftovers), 1)
        published = self.folder / f"{self.finding}.1.json"
        self.assertTrue(os.path.samestat(leftovers[0].stat(), published.stat()))
        retry = self.run_edit(self.edit)
        expected = f"Recorded revision 1.{os.linesep}".encode("ascii")
        self.assertEqual((retry.returncode, retry.stdout), (0, expected), retry.stderr)
        self.assertEqual(self.run_edit({**self.edit, "decision": "dismissed"}).returncode, 2)
        self.assertEqual(self.run_edit({**self.edit, "expected_revision": 1}).returncode, 0)
        self.assert_history([1, 2])

    def test_crash_before_the_content_is_flushed_publishes_nothing(self):
        result = self.crash_with("os.fsync=lambda fd: os._exit(79)", self.edit)
        self.assertEqual(result.returncode, 79)
        self.assert_history([])
        self.assertEqual(self.run_edit({**self.edit, "decision": "dismissed"}).returncode, 0)
        self.assertEqual(read_review(self.folder / f"{self.finding}.1.json")["decision"], "dismissed")

    def test_identical_retry_makes_the_existing_name_durable(self):
        append_review(self.folder, self.raw, self.finding, self.edit)
        flushed = []
        real = os.fsync

        def record(descriptor):
            flushed.append(os.fstat(descriptor))
            return real(descriptor)
        with patch("os.fsync", side_effect=record):
            self.assertEqual(append_review(self.folder, self.raw, self.finding, self.edit), 1)
        if os.name == "posix":
            self.assertTrue(any(os.path.samestat(item, self.folder.stat()) for item in flushed))

    def test_missing_directory_is_an_input_error_rather_than_a_conflict(self):
        missing = self.root / "mistyped-reviews"
        for revision in (0, 1, 3):
            with self.subTest(expected_revision=revision):
                result = self.run_edit({**self.edit, "expected_revision": revision}, missing)
                self.assertEqual((result.returncode, result.stdout), (1, b""))
                self.assertIn(b"Check the private inputs and directory", result.stderr)
        self.assertFalse(missing.exists())
        plain_file = self.root / "not-a-directory"
        plain_file.write_bytes(b"")
        self.assertEqual(self.run_edit({**self.edit, "expected_revision": 1}, plain_file).returncode, 1)

    def test_competing_entry_published_between_read_and_link(self):
        rival = {**self.edit, "author": "bob", "decision": "dismissed"}
        real_link = os.link
        pending = []

        def publish_rival_first(source, target, **kwargs):
            if pending:
                append_review(self.folder, self.raw, self.finding, pending.pop())
            return real_link(source, target, **kwargs)
        pending.append(rival)
        with patch("os.link", side_effect=publish_rival_first):
            with self.assertRaises(RevisionConflict):
                append_review(self.folder, self.raw, self.finding, self.edit)
        self.assertEqual(read_review(self.folder / f"{self.finding}.1.json")["author"], "bob")
        # The same race with a byte-identical retry is accepted as that retry.
        rival["expected_revision"] = 1
        pending.append(rival)
        with patch("os.link", side_effect=publish_rival_first):
            self.assertEqual(append_review(self.folder, self.raw, self.finding, dict(rival)), 2)
        self.assertFalse(pending)
        self.assert_history([1, 2])

    @unittest.skipUnless(os.name == "posix", "requires unprivileged symbolic links")
    def test_dangling_symlink_at_the_next_revision_is_never_followed(self):
        outside = self.root / "outside-target"
        link = self.folder / f"{self.finding}.1.json"
        link.symlink_to(outside)
        result = self.run_edit(self.edit)
        self.assertEqual((result.returncode, result.stdout), (1, b""))
        self.assertFalse(outside.exists())
        self.assertTrue(link.is_symlink())
        self.assertEqual(self.run_edit({**self.edit, "expected_revision": 1}).returncode, 1)

    @unittest.skipUnless(os.name == "posix", "requires POSIX permissions")
    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root bypasses directory permissions")
    def test_read_only_history_refuses_new_entries_but_reads_old_ones(self):
        self.assertEqual(self.run_edit(self.edit).returncode, 0)
        first = self.folder / f"{self.finding}.1.json"
        first.chmod(0o400)
        self.folder.chmod(0o500)
        self.addCleanup(self.folder.chmod, 0o700)
        # Without write access even an identical retry fails closed; it cannot stage its comparison copy.
        for edit in ({**self.edit, "expected_revision": 1}, self.edit):
            result = self.run_edit(edit)
            self.assertEqual((result.returncode, result.stdout), (1, b""))
        self.assertEqual([path.name for path in self.folder.iterdir()], [first.name])
        self.folder.chmod(0o700)
        self.assertEqual(self.run_edit({**self.edit, "expected_revision": 1}).returncode, 0)
        self.assert_history([1, 2])

    def test_unicode_reasons_are_counted_in_code_points_and_stored_as_ascii(self):
        cases = (("\U0001f512" * 4096, True), ("\U0001f512" * 4097, False),
                 ("e\u0301" * 2048, True), ("e\u0301" * 2048 + "e", False),
                 ("\ud800 lone surrogate", False), ("\u00a0\u2003\n", False), ("\u200b", True))
        expected = 0
        for reason, accepted in cases:
            with self.subTest(reason=reason[:8], length=len(reason)):
                edit = {**self.edit, "reason": reason, "expected_revision": expected}
                result = self.run_edit(edit)
                self.assertEqual(result.returncode, 0 if accepted else 1, result.stderr)
                if accepted:
                    expected += 1
                    stored = (self.folder / f"{self.finding}.{expected}.json").read_bytes()
                    self.assertTrue(stored.isascii())
                    self.assertEqual(json.loads(stored)["reason"], reason)
        # Canonically equivalent text is a different edit: its bytes, and so its retry, differ.
        composed = {**self.edit, "reason": unicodedata.normalize("NFC", "Caf\u00e9 checked"),
                    "expected_revision": expected}
        decomposed = {**composed, "reason": unicodedata.normalize("NFD", composed["reason"])}
        self.assertEqual(self.run_edit(composed).returncode, 0)
        self.assertEqual(self.run_edit(decomposed).returncode, 2)
        self.assertEqual(self.run_edit(composed).returncode, 0)

    def test_oversize_or_ambiguous_decision_input_is_refused(self):
        valid = json.dumps(self.edit).encode()
        revision = b'"expected_revision": 0'
        for raw in (valid + b" " * (64 * 1024 - len(valid) + 1), b"\xef\xbb\xbf" + valid,
                    valid.replace(revision, revision + b', "expected_revision": 0'),
                    valid.replace(revision, b'"expected_revision": 0, "\\u0065xpected_revision": 0'),
                    valid.replace(revision, b'"expected_revision": 0.0'),
                    valid.replace(revision, b'"expected_revision": -0.0'),
                    valid.replace(revision, b'"expected_revision": ' + b"1" * 5000),
                    valid.replace(revision, b'"expected_revision": NaN'),
                    valid.replace(revision, b'"expected_revision": 1e999')):
            with self.subTest(raw=raw[:40], length=len(raw)):
                result = self.run_edit(None, raw_input=raw)
                self.assertEqual((result.returncode, result.stdout), (1, b""))
                self.assertNotIn(b"Traceback", result.stderr)
        self.assert_history([])
        escaped = valid.replace(b'"alice"', b'"al\\u0069ce"').replace(revision, b'"expected_revision": -0')
        padded = escaped + b" " * (64 * 1024 - len(escaped))
        self.assertEqual(self.run_edit(None, raw_input=padded).returncode, 0)
        # The escaped spelling and -0 decode to the stored edit, so the plain retry is identical.
        self.assertEqual(self.run_edit(self.edit).returncode, 0)
        self.assert_history([1])

    def test_windows_style_and_reserved_finding_names_never_reach_the_filesystem(self):
        before = sorted(self.root.rglob("*"))
        for finding in ("..\\..\\outside", "C:\\Windows\\win.ini", "CON", "nul.json", "aux",
                        self.finding.upper(), self.finding + ".json", self.finding + " ",
                        self.finding[:-1] + "\u0435", "../" + self.finding):
            with self.subTest(finding=finding):
                result = subprocess.run(
                    [sys.executable, "-m", "tools.wirezap.review", str(self.record), "--directory",
                     str(self.folder), f"--finding={finding}"], cwd=ROOT,
                    input=json.dumps(self.edit).encode(), capture_output=True, timeout=20)
                self.assertEqual((result.returncode, result.stdout), (1, b""))
        self.assertEqual(sorted(self.root.rglob("*")), before)
        for revision in range(3):
            append_review(self.folder, self.raw, self.finding, {**self.edit, "expected_revision": revision})
        names = [path.name for path in self.folder.iterdir()]
        # Lower-case names from a fixed alphabet stay distinct on case-insensitive filesystems.
        self.assertEqual(len({name.casefold() for name in names}), len(names))
        for name in names:
            self.assertRegex(name, r"\Awz1-[0-9a-f]{64}\.[1-9][0-9]*\.json\Z")

    def test_stored_digests_match_the_validated_bytes(self):
        whitespace = self.raw + b"\n"
        self.record.write_bytes(whitespace)
        self.assertEqual(self.run_edit(self.edit).returncode, 0)
        path = self.folder / f"{self.finding}.1.json"
        entry = read_review(path)
        self.assertEqual(entry["assessment_sha256"], hashlib.sha256(whitespace).hexdigest())
        self.assertNotIn("har_sha256", entry)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(path.stat().st_mode) & 0o077, 0)
