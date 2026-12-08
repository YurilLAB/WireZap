import copy
from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
import zipfile

from test_wirezap_cli import ROOT, assessment
from test_wirezap_har import archive, entry, record_for
from tools.wirezap.assessment import report_from_record


def run_command(command):
    return subprocess.run(command, cwd=ROOT, capture_output=True, timeout=20)


def compete(commands):
    gate = threading.Barrier(len(commands))

    def run(command):
        gate.wait(timeout=20)
        return run_command(command)

    with ThreadPoolExecutor(max_workers=len(commands)) as workers:
        return list(workers.map(run, commands))


class FindingHandoffTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "assessment-canary.json"
        self.ledger = self.root / "ledger"
        self.ledger.mkdir(mode=0o700)
        self.record = assessment()
        self.finding = self.load_record(self.record)[0]
        self.destination = "board-canary"

    def load_record(self, record, har=None):
        self.source.write_text(json.dumps(record), encoding="utf-8")
        return [row["finding_id"] for row in report_from_record(record, har=har)["findings"]]

    def approve(self, folder="recipient", finding=None, extra=()):
        destination = self.root / folder
        destination.mkdir()
        result = run_command([
            sys.executable, "-m", "tools.wirezap.draft", self.source, "--finding", finding or self.finding,
            "--share-to", destination, *extra,
        ])
        self.assertEqual(result.returncode, 0, result.stderr)
        return destination / "wirezap-finding.zip"

    def command(self, action, *extra, finding=None, destination=None):
        return [
            sys.executable, "-m", "tools.wirezap.handoff", action,
            *([self.source] if action == "prepare" else []),
            "--finding", finding or self.finding, "--destination", destination or self.destination,
            "--directory", self.ledger, *extra,
        ]

    def success(self, command, expected, ticket=None):
        result = run_command(command)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(json.loads(result.stdout), {"status": expected, "ticket": ticket})

    def failure(self, command, expected):
        result = run_command(command)
        self.assertEqual(result.returncode, expected, result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertNotIn(b"canary", result.stderr)
        self.assertNotIn(self.finding.encode(), result.stderr)
        self.assertNotIn(b"Traceback", result.stderr)

    def test_exact_approval_and_immutable_source_even_if_public_text_matches(self):
        approved = self.approve()
        canonical = approved.read_bytes()
        command = self.command("prepare", "--approved-zip", approved)
        altered = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(canonical)) as original, zipfile.ZipFile(altered, "w") as copy_zip:
            info = original.getinfo("finding.txt")
            copy_zip.writestr(info, original.read(info))
            copy_zip.comment = b"metadata-canary"
        for incorrect in (canonical[:-1], canonical + b"trailing-canary", altered.getvalue(), bytes(65537)):
            with self.subTest(length=len(incorrect)):
                approved.write_bytes(incorrect)
                self.failure(command, 1)
                self.assertEqual(list(self.ledger.iterdir()), [])
        approved.write_bytes(canonical)
        self.success(command, "prepared")
        self.success(command, "pending")
        expected_files = {path.name: path.read_bytes() for path in self.ledger.iterdir()}
        self.record["private_note"] = "review-canary"
        self.load_record(self.record)
        self.assertEqual(self.approve(folder="again").read_bytes(), canonical)
        self.failure(command, 2)
        self.assertEqual({path.name: path.read_bytes() for path in self.ledger.iterdir()}, expected_files)
        self.success(self.command("status"), "pending")

    def test_optional_har_requires_exact_verified_capture(self):
        raw = archive(entry())
        capture = self.root / "capture-canary.har"
        capture.write_bytes(raw)
        self.finding = self.load_record(record_for(raw), har=raw)[0]
        approved = self.approve(extra=("--har", capture))
        command = self.command("prepare", "--approved-zip", approved)
        self.failure(command, 1)
        self.success([*command, "--har", capture], "prepared")
        stored = json.loads(next(self.ledger.glob("*.prepared.json")).read_bytes())
        self.assertEqual(stored["har_sha256"], hashlib.sha256(raw).hexdigest())
        capture.write_bytes(raw + b" ")
        self.failure([*command, "--har", capture], 1)
        self.load_record(record_for(capture.read_bytes()), har=capture.read_bytes())
        self.failure([*command, "--har", capture], 2)
        self.success(self.command("status"), "pending")

    def test_two_equal_public_archives_have_separate_finding_and_destination_histories(self):
        other = copy.deepcopy(self.record["findings"][0])
        other["evidence_checks"]["context"]["route_id"] = other["route_id"] = "second-canary"
        self.record["findings"].append(other)
        first, second = self.load_record(self.record)
        self.assertNotEqual(first, second)
        first_zip = self.approve("first", first)
        second_zip = self.approve("second", second)
        self.assertEqual(first_zip.read_bytes(), second_zip.read_bytes())
        for finding, destination in ((first, "board-A"), (second, "board-A"), (first, "board-a")):
            command = self.command("prepare", "--approved-zip", first_zip, finding=finding, destination=destination)
            self.success(command, "prepared")
        self.success(self.command("record", "--ticket", "T-1", finding=first, destination="board-A"),
                     "recorded", "T-1")
        self.success(self.command("status", finding=first, destination="board-a"), "pending")
        self.success(self.command("status", finding=second, destination="board-A"), "pending")
        self.assertEqual(len(list(self.ledger.glob("*.prepared.json"))), 3)

    def test_competing_prepares_and_conflicting_ticket_writers(self):
        prepare = self.command("prepare", "--approved-zip", self.approve())
        results = compete([prepare] * 4)
        for result in results:
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertCountEqual([json.loads(result.stdout)["status"] for result in results],
                              ["prepared", "pending", "pending", "pending"])
        tickets = ["T-10", "T-11", "T-12", "T-13"]
        results = compete([self.command("record", "--ticket", ticket) for ticket in tickets])
        self.assertCountEqual([result.returncode for result in results], [0, 2, 2, 2])
        winner = tickets[next(i for i, result in enumerate(results) if result.returncode == 0)]
        self.success(self.command("record", "--ticket", winner), "recorded", winner)
        self.success(self.command("status"), "recorded", winner)
        self.success(prepare, "recorded", winner)
        for path in self.ledger.iterdir():
            self.assertNotIn(b"private-route-canary", path.read_bytes())
            self.assertNotIn(self.destination, path.name)
            if os.name == "posix":
                self.assertEqual(path.stat().st_mode & 0o077, 0)

    def test_restart_reconciles_a_lost_response_after_prepare_and_record(self):
        prepare = self.command("prepare", "--approved-zip", self.approve())
        record = self.command("record", "--ticket", "T-1")
        crash_before_print = (
            "import os; from tools.wirezap import handoff; "
            "handoff.write_stdout = lambda _: os._exit(47); handoff.main()"
        )
        for command, status, ticket in ((prepare, "pending", None), (record, "recorded", "T-1")):
            result = run_command([sys.executable, "-c", crash_before_print, *command[3:]])
            self.assertEqual(result.returncode, 47, result.stderr)
            self.assertEqual(result.stdout, b"")
            self.success(self.command("status"), status, ticket)
            self.success(command, status, ticket)

    def test_missing_corrupt_or_substituted_ledger_does_not_confirm_a_ticket(self):
        self.failure(self.command("status"), 1)
        self.failure(self.command("record", "--ticket", "T-1"), 1)
        self.assertEqual(list(self.ledger.iterdir()), [])
        prepare = self.command("prepare", "--approved-zip", self.approve())
        self.success(prepare, "prepared")
        record = self.command("record", "--ticket", "T-1")
        self.success(record, "recorded", "T-1")
        receipt, = self.ledger.glob("*.ticket.json")
        original = receipt.read_bytes()
        document = json.loads(original)
        document["reservation_sha256"] = "0" * 64
        receipt.write_text(json.dumps(document), encoding="utf-8")
        self.failure(self.command("status"), 1)
        self.failure(prepare, 1)
        self.failure(record, 2)
        receipt.write_bytes(original)
        reservation, = self.ledger.glob("*.prepared.json")
        reservation.write_bytes(b'{"private-canary":null}')
        self.failure(self.command("status"), 1)
        self.failure(record, 1)
        self.failure(prepare, 2)
        if os.name == "posix":
            external = self.root / "outside-canary"
            external.write_bytes(original)
            reservation.unlink()
            reservation.symlink_to(external)
            self.failure(self.command("status"), 1)
            self.failure(prepare, 1)
            self.assertEqual(external.read_bytes(), original)

    def test_crafted_ticket_ids_are_refused_and_recorded_ids_compare_literally(self):
        prepare = self.command("prepare", "--approved-zip", self.approve())
        self.success(prepare, "prepared")
        crafted = ("", " ", "ENG 42", "ENG-42\n", "#42", "owner/repo#42", "../ENG-42", "ENG-42/../1",
                   "C:\\ENG-42", "-42", "_42", "ENG\u201042", "\u0415NG-42", "ENG-\uff14\uff12", "x" * 129,
                   '{"ticket":"T-1"}', "ENG-42\u200b")
        for ticket in crafted:
            with self.subTest(ticket=ticket):
                self.failure(self.command("record", f"--ticket={ticket}"), 1)
                self.assertFalse(list(self.ledger.glob("*.ticket.json")))
        self.success(self.command("status"), "pending")
        self.success(self.command("record", "--ticket", "ENG-42"), "recorded", "ENG-42")
        # Trackers may resolve keys case-insensitively, but the receipt keeps the observed spelling.
        for other in ("eng-42", "ENG-042", "ENG-43", "x" * 128):
            with self.subTest(other=other):
                self.failure(self.command("record", f"--ticket={other}"), 2)
        self.success(self.command("record", "--ticket", "ENG-42"), "recorded", "ENG-42")
        self.success(self.command("status"), "recorded", "ENG-42")

    def test_reserved_and_case_variant_aliases_never_become_filenames(self):
        approved = self.approve()
        aliases = ("CON", "con", "NUL", "COM1", "LPT9", "aux", "PRN", "board", "Board", "BOARD")
        for alias in aliases:
            self.success(self.command("prepare", "--approved-zip", approved, destination=alias), "prepared")
        names = [path.name for path in self.ledger.iterdir()]
        self.assertEqual(len(names), len(aliases))
        self.assertEqual(len({name.casefold() for name in names}), len(names))
        for name in names:
            self.assertRegex(name, r"\Awzh1-[0-9a-f]{64}\.prepared\.json\Z")
        for alias in ("", "a b", "../board", "board/x", "C:board", "b\u00f6rd", "x" * 129, ".board"):
            with self.subTest(alias=alias):
                self.failure(self.command("status", destination=alias), 1)
        self.assertEqual(sorted(path.name for path in self.ledger.iterdir()), sorted(names))

    def test_interrupted_reservation_or_receipt_write_can_be_retried(self):
        prepare = self.command("prepare", "--approved-zip", self.approve())
        record = self.command("record", "--ticket", "T-7")
        before_link = "from tools.wirezap import handoff; os.link=lambda *a,**k: os._exit(61); handoff.main()"
        after_link = ("from tools.wirezap import handoff; real=os.link; "
                      "os.link=lambda *a,**k: (real(*a,**k), os._exit(62)); handoff.main()")
        for command, status, ticket, kind in ((prepare, "prepared", None, "prepared"),
                                              (record, "recorded", "T-7", "ticket")):
            crashed = run_command([sys.executable, "-c", "import os; " + before_link, *command[3:]])
            self.assertEqual((crashed.returncode, crashed.stdout), (61, b""))
            self.assertFalse(list(self.ledger.glob(f"wzh1-*.{kind}.json")))
            leftovers = [path for path in self.ledger.iterdir() if path.name.startswith(".wirezap-")]
            self.assertEqual(len(leftovers), 1)
            leftovers[0].unlink()
            self.success(command, status, ticket)
        for path in self.ledger.iterdir():
            path.unlink()
        for command, status, ticket in ((prepare, "pending", None), (record, "recorded", "T-7")):
            crashed = run_command([sys.executable, "-c", "import os; " + after_link, *command[3:]])
            self.assertEqual((crashed.returncode, crashed.stdout), (62, b""))
            self.success(command, status, ticket)
        self.assertEqual(len(list(self.ledger.glob("wzh1-*.json"))), 2)

    @unittest.skipUnless(os.name == "posix", "requires POSIX permissions")
    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root bypasses directory permissions")
    def test_read_only_ledger_reports_status_but_records_nothing(self):
        prepare = self.command("prepare", "--approved-zip", self.approve())
        self.success(prepare, "prepared")
        self.ledger.chmod(0o500)
        self.addCleanup(self.ledger.chmod, 0o700)
        self.success(self.command("status"), "pending")
        self.failure(self.command("record", "--ticket", "T-1"), 1)
        self.failure(prepare, 1)
        self.assertEqual(len(list(self.ledger.iterdir())), 1)
        self.ledger.chmod(0o700)
        self.success(self.command("record", "--ticket", "T-1"), "recorded", "T-1")

    def test_repeated_publication_flushes_the_ledger_directory(self):
        prepare = self.command("prepare", "--approved-zip", self.approve())
        self.success(prepare, "prepared")
        self.success(self.command("record", "--ticket", "T-1"), "recorded", "T-1")
        probe = (
            "import os, stat, sys; from tools.wirezap import handoff; real=os.fsync; seen=[]\n"
            "def fsync(fd):\n    seen.append(stat.S_ISDIR(os.fstat(fd).st_mode)); return real(fd)\n"
            "os.fsync=fsync; code=handoff.main(); sys.stderr.write(repr(seen)); raise SystemExit(code)"
        )
        for command in (prepare, self.command("record", "--ticket", "T-1")):
            result = run_command([sys.executable, "-c", probe, *command[3:]])
            self.assertEqual(result.returncode, 0, result.stderr)
            # The staged copy is discarded, but the existing names are made durable before success.
            self.assertEqual(result.stderr, b"[False, True]" if os.name == "posix" else b"[False]")
        self.assertEqual(len(list(self.ledger.iterdir())), 2)
