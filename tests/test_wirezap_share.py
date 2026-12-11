"""Exercise the files a recipient of a redacted handoff actually receives."""

import copy
import errno
import io
import json
import os
import re
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from test_wirezap_cli import ROOT, assessment
from tools.wirezap.assessment import report_from_record


CANARY = "Private-Author-Canary"
COVERAGE = {"expected": 1, "reached": 1, "status": "complete"}


def reference_zip(name, content):
    """Encode the one-member recipient archive from PKWARE APPNOTE 6.3.10, without zipfile.

    Local header (4.3.7), central directory header (4.3.12) and end record (4.3.16).
    Version 2.0 made by MS-DOS (4.4.2), stored (4.4.5), 1980-01-01 00:00:00 in MS-DOS
    date and time (4.4.6), no flags, extra fields, comments or Unix permission bits; only
    the MS-DOS archive attribute (0x20) is set (4.4.15).
    """
    name = name.encode("ascii")
    crc, size, dos_time, dos_date = zlib.crc32(content), len(content), 0, (1 << 5) | 1
    local = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, 0, dos_time, dos_date,
                        crc, size, size, len(name), 0) + name
    central = struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 0, 0, dos_time, dos_date,
                          crc, size, size, len(name), 0, 0, 0, 0, 0x20, 0) + name
    end = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(central), len(local) + size, 0)
    return local + content + central + end


def private_record(label="private-alpha", run="baseline", rows=None):
    """Build independent findings with known verdicts, including repeat rule IDs."""
    record = assessment()
    record.update(project_id=label, run_id=f"{label}-{run}")
    route = f"{label}-route"
    identity = {key: record[key] for key in ("project_id", "run_id")}
    record["coverage"].update(**identity, expected_routes=[route])
    record["coverage"]["observations"][0]["route_id"] = route
    template = record["findings"].pop()
    if rows is None:
        rows = [("a", 12, "high", True), ("b", 12, "high", True), ("c", 2, "low", False)]
    for selector, rule, severity, observed in rows:
        row = copy.deepcopy(template)
        row.update(**identity, route_id=route, target_id=f"{label}-{selector}",
                   rule_id=rule, severity=severity)
        checks = row["evidence_checks"]
        checks.update(context={key: row[key] for key in template["evidence_checks"]["context"]},
                      evidence_observed=observed)
        record["findings"].append(row)
    return record


def invoke(module, *args, cwd=ROOT, **kwargs):
    return subprocess.run([sys.executable, "-m", module, *map(str, args)], cwd=cwd,
                          capture_output=True, timeout=15, check=False, **kwargs)


class RecipientExportTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.destination = self.root / CANARY
        self.destination.mkdir()

    def save(self, record, name=CANARY):
        file = self.root / (name + ".json")
        file.write_text(json.dumps(record), encoding="utf-8")
        return file

    def inspect(self, kind, destination=None):
        path = (destination or self.destination) / f"wirezap-{kind}.zip"
        # Reading can update atime, so inspect the file before opening it.
        info = path.stat()
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
            self.assertEqual(info.st_mtime_ns, 315532800_000_000_000)
            self.assertEqual(info.st_atime_ns, 315532800_000_000_000)
        raw = path.read_bytes()
        member = "finding.txt" if kind == "finding" else "report.json"
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            self.assertEqual(archive.namelist(), [member])
            self.assertEqual(archive.comment, b"")
            item = archive.getinfo(member)
            self.assertEqual(item.date_time, (1980, 1, 1, 0, 0, 0))
            self.assertEqual((item.comment, item.extra), (b"", b""))
            self.assertEqual((item.create_system, item.external_attr, item.internal_attr), (0, 0x20, 0))
            self.assertEqual(item.header_offset, 0)
            self.assertIsNone(archive.testzip())
            payload = archive.read(item)
        # ZipInfo reads the central directory. A local header can have distinct extras.
        local = struct.unpack_from("<4s5H3I2H", raw)
        self.assertEqual((local[0], local[4], local[5]), (b"PK\x03\x04", 0, 33))
        name_len, extra_len = local[-2:]
        self.assertEqual(raw[30:30 + name_len], member.encode())
        self.assertEqual(extra_len, 0)
        self.assertEqual(raw[-22:-18], b"PK\x05\x06")
        for content in (raw, payload):
            self.assertNotIn(CANARY.encode(), content)
            self.assertNotIn(b"wz1-", content)
            self.assertNotIn(b"wza1-", content)
        return raw, payload

    def test_file_metadata_unknown_fields_and_private_ids_do_not_change_handoff(self):
        baseline = None
        for idx, label in enumerate(("private-alpha", "private-omega")):
            record = private_record(label)
            if idx:
                record["findings"].reverse()
            secret = CANARY + str(idx) + "\n\u202e"
            for obj in (record, record["coverage"], *record["findings"]):
                obj.update(author=secret, attachment={"gps": secret, "EXIF": secret},
                           raw_http="Cookie: " + secret)
            source = self.save(record, CANARY + str(idx))
            # Disjoint timestamps, modes, names, content and (where supported) extended attributes.
            os.utime(source, (1_600_000_000 + idx * 100_000, ) * 2)
            source.chmod(0o640 if idx == 0 else 0o600)
            marked = False
            if hasattr(os, "setxattr"):
                try:
                    os.setxattr(source, "user.wirezap_test_author", secret.encode())
                    marked = True
                except OSError as error:
                    if error.errno not in (errno.ENOTSUP, errno.EPERM, errno.EACCES):
                        raise
            destination = self.destination / str(idx)
            destination.mkdir()
            env = dict(os.environ, TZ=("Pacific/Auckland" if idx else "UTC"))
            result = invoke("tools.wirezap", source, "--share-to", destination, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, b"")
            self.assertNotIn(CANARY.encode(), result.stderr)
            raw, payload = self.inspect("assessment", destination)
            if marked:
                self.assertNotIn("user.wirezap_test_author",
                                 os.listxattr(destination / "wirezap-assessment.zip"))
            document = json.loads(payload)
            self.assertEqual(set(document), {"report_type", "schema_version", "coverage", "findings"})
            self.assertEqual((document["report_type"], document["schema_version"]), ("assessment", 1))
            self.assertEqual(document["coverage"], COVERAGE)
            self.assertCountEqual(document["findings"], [
                {"rule_id": 12, "count": 2, "severity": "high", "verification": "reproduced"},
                {"rule_id": 2, "count": 1, "severity": "low", "verification": "did_not_reproduce"},
            ])
            if baseline is not None:
                self.assertEqual(raw, baseline)
            baseline = raw

    def test_compared_groups_and_absent_findings_survive_redaction(self):
        before = private_record()
        after = private_record(run="next", rows=[
            ("a", 12, "high", False), ("b", 12, "high", False), ("d", 3, "medium", None),
        ])
        result = invoke("tools.wirezap.compare", self.save(before), self.save(after, "other"),
                        "--share-to", self.destination)
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertEqual(result.stdout, b"")
        _, payload = self.inspect("comparison")
        document = json.loads(payload)
        self.assertEqual(set(document), {
            "report_type", "schema_version", "before", "after", "comparison_limits", "findings",
        })
        self.assertEqual(document["report_type"], "comparison")
        self.assertEqual((document["before"], document["after"]), (COVERAGE, COVERAGE))
        self.assertCountEqual(document["comparison_limits"], [
            "finding_set_changed", "after_findings_inconclusive",
        ])
        self.assertCountEqual(document["findings"], [
            {"rule_id": 12, "count": 2, "before": {"severity": "high", "verification": "reproduced"},
             "after": {"severity": "high", "verification": "did_not_reproduce"}},
            {"rule_id": 2, "count": 1, "before": {"severity": "low", "verification": "did_not_reproduce"},
             "after": None},
            {"rule_id": 3, "count": 1, "before": None,
             "after": {"severity": "medium", "verification": "inconclusive"}},
        ])

    def test_draft_omits_truncated_and_full_identifiers(self):
        record = private_record(rows=[("a", 12, "high", False), ("b", 99998, "low", True)])
        record["coverage"]["browser_ready"] = False
        ref = next(row["finding_id"] for row in report_from_record(record)["findings"]
                   if row["rule_id"] == 12)
        result = invoke("tools.wirezap.draft", self.save(record), "--finding", ref,
                        "--share-to", self.destination)
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertEqual(result.stdout, b"")
        _, payload = self.inspect("finding")
        for token in (b"rule 12", b"high", b"incomplete", b"did not reproduce", b"before deciding"):
            self.assertIn(token, payload)
        for token in (ref[4:16].encode(), b"99998", b"low", b"private-alpha"):
            self.assertNotIn(token, payload)

    def test_two_processes_publish_exactly_one_complete_archive(self):
        source = self.save(private_record())
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(invoke, "tools.wirezap", source, "--share-to", self.destination)
                       for _ in range(2)]
        results = [future.result() for future in futures]
        self.assertCountEqual([result.returncode for result in results], [0, 1])
        for result in results:
            self.assertEqual(result.stdout, b"")
            self.assertNotIn(CANARY.encode(), result.stderr)
        self.inspect("assessment")
        self.assertEqual([f.name for f in self.destination.iterdir()], ["wirezap-assessment.zip"])

    def test_existing_file_or_symlink_is_never_followed_or_replaced(self):
        source = self.save(private_record())
        output = self.destination / "wirezap-assessment.zip"
        output.write_bytes(b"original")
        result = invoke("tools.wirezap", source, "--share-to", self.destination)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(output.read_bytes(), b"original")
        if os.name == "posix":
            output.unlink()
            output.symlink_to(source)
            contents = source.read_bytes()
            result = invoke("tools.wirezap", source, "--share-to", self.destination)
            self.assertEqual(result.returncode, 1)
            self.assertTrue(output.is_symlink())
            self.assertEqual(source.read_bytes(), contents)
            output.unlink()
            output.symlink_to(self.root / "missing-target")
            result = invoke("tools.wirezap", source, "--share-to", self.destination)
            self.assertEqual(result.returncode, 1)
            self.assertFalse((self.root / "missing-target").exists())
        self.assertEqual([f.name for f in self.destination.iterdir()], [output.name])

    def test_conflicting_private_output_and_invalid_input_publish_nothing(self):
        record = self.save(private_record())
        diagnostics = self.destination / (CANARY + ".json")
        result = invoke("tools.wirezap", record, "--share-to", self.destination,
                        "--route-diagnostics", diagnostics, "--har", self.root / CANARY)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(CANARY.encode(), result.stderr)
        self.assertEqual(result.stdout, b"")
        record.write_bytes(b'{"partial":')
        result = invoke("tools.wirezap", record, "--share-to", self.destination)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertNotIn(CANARY.encode(), result.stderr)
        self.assertEqual(list(self.destination.iterdir()), [])

    def test_every_reason_a_comparison_can_give_may_be_shared(self):
        from tools.wirezap import comparison as comparison_module
        from tools.wirezap.comparison import compare_assessments
        from tools.wirezap.sharing import _PUBLIC_LIMITS, comparison_document

        # The reasons the comparison's source names, with its two sides filled in.
        source = Path(comparison_module.__file__).read_text(encoding="utf-8")
        suffixes = "changed|unknown|missing|reused|incomplete|inconclusive|coverage_from_copies"
        named = set()
        for literal in re.findall(r'"((?:\{side\}|[a-z])[a-z_]*_(?:' + suffixes + r'))"', source):
            for side in ("before", "after") if "{side}" in literal else ("",):
                named.add(literal.replace("{side}", side))
        self.assertIn("before_coverage_from_copies", named)
        self.assertGreater(len(named), 15)
        self.assertEqual(set(), named - _PUBLIC_LIMITS)

        comparison = compare_assessments(private_record(), private_record(run="next"))
        comparison["comparison_limits"] += ["before_coverage_from_copies", "after_coverage_from_copies"]
        shared = comparison_document(comparison)["comparison_limits"]
        self.assertIn("before_coverage_from_copies", shared)
        self.assertIn("after_coverage_from_copies", shared)

    def test_future_comparison_reason_cannot_be_copied_into_a_recipient_document(self):
        from tools.wirezap.comparison import compare_assessments
        from tools.wirezap.sharing import comparison_document

        comparison = compare_assessments(private_record(), private_record(run="next"))
        comparison["comparison_limits"].append(CANARY)
        with self.assertRaises(ValueError) as error:
            comparison_document(comparison)
        self.assertNotIn(CANARY, str(error.exception))

    def test_recipient_projection_refuses_private_values_in_known_fields(self):
        from tools.wirezap.comparison import compare_assessments
        from tools.wirezap.sharing import assessment_document, comparison_document

        record = private_record()
        report = report_from_record(record)
        compared = compare_assessments(record, private_record(run="next"))
        for convert, original, path in (
            (assessment_document, report, ("coverage", "status")),
            (assessment_document, report, ("coverage", "expected")),
            (assessment_document, report, ("findings", 0, "rule_id")),
            (assessment_document, report, ("findings", 0, "severity")),
            (assessment_document, report, ("findings", 0, "verification")),
            (comparison_document, compared, ("after", "coverage", "reached")),
            (comparison_document, compared, ("findings", 0, "before", "severity")),
            (comparison_document, compared, ("findings", 0, "after", "verification")),
        ):
            value = copy.deepcopy(original)
            parent = value
            for key in path[:-1]:
                parent = parent[key]
            parent[path[-1]] = CANARY
            with self.subTest(path=path), self.assertRaises(ValueError) as error:
                convert(value)
            self.assertNotIn(CANARY, str(error.exception))

    def test_archive_bytes_match_an_independent_encoding_for_every_kind(self):
        from tools.wirezap.sharing import write_recipient_zip

        members = {"assessment": "report.json", "comparison": "report.json",
                   "finding": "finding.txt", "browser-states": "report.json"}
        for kind, member in members.items():
            for content in (b"", b"{}\n", "café\n".encode(), bytes(range(256)) * 300):
                with self.subTest(kind=kind, size=len(content)):
                    output = io.BytesIO()
                    write_recipient_zip(output, kind, content)
                    self.assertEqual(output.getvalue(), reference_zip(member, content))

    def test_cli_archives_are_identical_across_umask_time_zone_and_locale(self):
        source = self.save(private_record())
        archives = []
        for index, (umask, zone, locale) in enumerate((
            (0o022, "UTC", "C.UTF-8"), (0o000, "Pacific/Chatham", "C"),
            (0o077, "America/St_Johns", "POSIX"),
        )):
            destination = self.destination / str(index)
            destination.mkdir()
            env = dict(os.environ, TZ=zone, LC_ALL=locale, LANG=locale)
            result = invoke("tools.wirezap", source, "--share-to", destination, env=env,
                            preexec_fn=(lambda mask=umask: os.umask(mask)) if os.name == "posix" else None)
            self.assertEqual(result.returncode, 0, result.stderr)
            raw, payload = self.inspect("assessment", destination)
            self.assertEqual(raw, reference_zip("report.json", payload))
            archives.append(raw)
        self.assertEqual(len(set(archives)), 1)

    def test_publication_error_leaves_no_final_or_temporary_file(self):
        from tools.wirezap.sharing import write_share

        for operation in ("os.fsync", "os.utime", "os.link"):
            with self.subTest(operation=operation):
                with patch(operation, side_effect=OSError("disk failure")):
                    with self.assertRaises(OSError):
                        write_share(self.destination, "assessment", b"{}\n")
                self.assertEqual(list(self.destination.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
