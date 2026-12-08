import gzip
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
import warnings
import zlib
import zipfile

from check_wirezap_embedded_sboms import verify
from test_wirezap_package_inventory import ADDON, CORE, LAUNCHER, LIB, ROOT, make_tar
from tools.wirezap.package_inventory import embedded_sboms


VERSION = ROOT.removeprefix("ZAP_")
BOM = json.dumps({
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "version": 1,
    "components": [{"type": "library", "name": "private-fixture-library", "version": "1"}],
}, indent=2).encode("utf-8")


def artifact(entries, compression=zipfile.ZIP_DEFLATED):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        for name, contents in entries:
            info = zipfile.ZipInfo(name)
            info.compress_type = compression
            archive.writestr(info, contents)
    return data.getvalue()


def sha256(contents):
    return hashlib.sha256(contents).hexdigest()


class PackageSbomTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.archive = Path(temp.name, "preview.tar.gz")
        self.valid = artifact([("bom.json", BOM)])

    def package(self, addon, core=None, extra=(), reverse=False):
        entries = [
            (LAUNCHER, b"launcher"),
            (CORE, self.valid if core is None else core),
            (ADDON, addon),
            (LIB, self.valid),
            *extra,
        ]
        if reverse:
            entries.reverse()
        self.archive.write_bytes(gzip.compress(make_tar(entries), mtime=0))

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, "-m", "tools.wirezap.package_inventory", *args, str(self.archive)],
            capture_output=True,
        )

    def test_public_report_binds_both_levels_and_omits_embedded_labels(self):
        addon_bom = BOM.replace(b"1.6", b"1.5") + b"\n"
        addon = artifact([("file.txt", b"opaque"), ("bom.json", addon_bom)])
        nested = (f"{ROOT}/plugin/nested/unused.zap", self.valid)
        self.package(addon, extra=[nested])
        check = self.cli("--embedded-sboms")
        self.assertEqual(check.returncode, 0, check.stderr)
        self.assertNotIn(b"private-fixture-library", check.stdout)
        report = json.loads(check.stdout)
        self.assertEqual(report, embedded_sboms(self.archive))
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["version"], VERSION)
        self.assertEqual(report["archive_sha256"], sha256(self.archive.read_bytes()))
        self.assertEqual(report["counts"], {"present": 2, "missing": 0, "invalid": 0})
        rows = report["artifacts"]
        self.assertEqual([row["path"] for row in rows], sorted((CORE, ADDON)))
        for row in rows:
            if row["path"] == CORE:
                kind, jar, bom, version = "core", self.valid, BOM, "1.6"
            else:
                kind, jar, bom, version = "addon", addon, addon_bom, "1.5"
            self.assertEqual(row["kind"], kind)
            self.assertEqual(row["artifact_sha256"], sha256(jar))
            self.assertEqual(row["bom_sha256"], sha256(bom))
            self.assertEqual(row["spec_version"], version)
            self.assertEqual(row["status"], "present")
            self.assertEqual(row["declared_components"], 1)

        self.package(addon, extra=[nested], reverse=True)
        reordered = embedded_sboms(self.archive)
        self.assertEqual(reordered["artifacts"], rows)
        self.assertNotEqual(reordered["archive_sha256"], report["archive_sha256"])

    def test_release_gate_accepts_explicit_addon_gap_and_checks_reported_declarations(self):
        self.archive = self.archive.with_name(ROOT + "_Linux.tar.gz")
        self.package(artifact([]))
        coverage = embedded_sboms(self.archive)
        digest = sha256(self.archive.read_bytes())
        self.assertIn("1 missing", verify(self.archive, coverage, digest))
        row = next(row for row in coverage["artifacts"] if row["kind"] == "core")
        for field, wrong in (("bom_sha256", "x"), ("spec_version", "9.0"),
                             ("declared_components", 0), ("dependency_records", 0)):
            with self.subTest(field=field):
                original = row[field]
                row[field] = wrong
                with self.assertRaises(ValueError):
                    verify(self.archive, coverage, digest)
                row[field] = original
        self.package(self.valid, core=artifact([]))
        with self.assertRaises(ValueError):
            verify(self.archive, embedded_sboms(self.archive), sha256(self.archive.read_bytes()))

    def test_release_gate_hashes_the_archive_that_it_reopens(self):
        self.archive = self.archive.with_name(ROOT + "_Linux.tar.gz")
        self.package(artifact([]))
        coverage = embedded_sboms(self.archive)
        digest = sha256(self.archive.read_bytes())
        verify(self.archive, coverage, digest)
        # The same members in another order: every row still matches, but the bytes differ.
        self.package(artifact([]), reverse=True)
        self.assertEqual(embedded_sboms(self.archive)["artifacts"], coverage["artifacts"])
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            verify(self.archive, coverage, digest)

    def test_distinguishes_missing_root_metadata_from_invalid_artifacts(self):
        aliases = artifact([(name, BOM) for name in ("BOM.JSON", "./bom.json", "META-INF/bom.json")])
        self.package(aliases, core=b"unreadable core")
        check = self.cli("--embedded-sboms")
        self.assertEqual(check.returncode, 3, check.stderr)
        report = json.loads(check.stdout)
        self.assertEqual(report["counts"], {"present": 0, "missing": 1, "invalid": 1})
        rows = {row["path"]: row for row in report["artifacts"]}
        self.assertEqual(rows[CORE]["status"], "invalid")
        self.assertEqual(rows[ADDON]["status"], "missing")
        self.assertEqual(rows[ADDON]["artifact_sha256"], sha256(aliases))
        for row in rows.values():
            self.assertNotIn("bom_sha256", row)
            self.assertNotIn("spec_version", row)

        legacy = self.cli()
        self.assertEqual(legacy.returncode, 0, legacy.stderr)
        files = json.loads(legacy.stdout)
        self.assertEqual(files["bomFormat"], "CycloneDX")
        self.assertEqual({item["name"] for item in files["components"]}, {ADDON, CORE, LAUNCHER, LIB})

    def test_rejects_duplicate_broken_or_unsupported_metadata(self):
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", message="Duplicate name:", category=UserWarning)
            duplicate = artifact([("bom.json", BOM), ("bom.json", BOM)])
        stored = artifact([("bom.json", BOM)], compression=zipfile.ZIP_STORED)
        corrupt_crc = stored.replace(b"private-fixture", b"changed-fixture")
        cases = {
            "duplicate entry": duplicate,
            "damaged BOM bytes": corrupt_crc,
            "truncated ZIP": self.valid[:-22],
        }
        for label, offset, fmt, value in (
            ("conflicting local method", 8, "<H", zipfile.ZIP_STORED),
            ("conflicting local CRC", 14, "<I", zlib.crc32(BOM) ^ 1),
        ):
            inconsistent = bytearray(self.valid)
            struct.pack_into(fmt, inconsistent, offset, value)
            cases[label] = bytes(inconsistent)
        for label, body in {
            "invalid encoding": b"\xff",
            "broken JSON": b"{",
            "wrong format": BOM.replace(b"CycloneDX", b"Other"),
            "unsupported version": BOM.replace(b'"1.6"', b'"9.9"'),
            "array root": b"[]",
            "duplicate keys": BOM.replace(b'"bomFormat":', b'"bomFormat": "other", "bomFormat":'),
            "invalid component list": BOM.replace(b'"components": [', b'"components": true, "data": ['),
        }.items():
            cases[label] = artifact([("bom.json", body)])
        for label, blob in cases.items():
            with self.subTest(label=label):
                self.package(blob)
                report = embedded_sboms(self.archive)
                self.assertEqual(report["counts"], {"present": 1, "invalid": 1, "missing": 0})
                addon = next(r for r in report["artifacts"] if r["path"] == ADDON)
                self.assertEqual(addon["status"], "invalid")
                self.assertEqual(addon["artifact_sha256"], sha256(blob))

    def test_streamed_zip_with_data_descriptor_and_zip64_member(self):
        class OutputOnly(io.BytesIO):
            def seek(self, *args):
                raise io.UnsupportedOperation("cannot seek")

        for compression in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            with self.subTest(compression=compression):
                output = OutputOnly()
                with zipfile.ZipFile(output, "w", compression=compression) as addon:
                    with addon.open("bom.json", "w", force_zip64=True) as member:
                        member.write(BOM)
                self.package(output.getvalue())
                report = embedded_sboms(self.archive)
                self.assertEqual(report["counts"], {"present": 2, "missing": 0, "invalid": 0})

    def test_compressed_document_must_fit_its_declared_size(self):
        # Give both ZIP headers the size and CRC for only the JSON prefix.
        # The compressed stream still includes the trailing text.
        add_on = bytearray(artifact([("bom.json", BOM + b"additional text")]))
        central = add_on.index(zipfile.stringCentralDir)
        for offset, value in (
            (14, zlib.crc32(BOM)),
            (22, len(BOM)),
            (central + 16, zlib.crc32(BOM)),
            (central + 24, len(BOM)),
        ):
            struct.pack_into("<I", add_on, offset, value)
        self.package(bytes(add_on))
        report = embedded_sboms(self.archive)
        rows = {row["path"]: row for row in report["artifacts"]}
        self.assertEqual(rows[ADDON]["status"], "invalid")
        self.assertEqual(rows[CORE]["status"], "present")

    def test_counts_declared_nested_components_and_empty_documents_separately(self):
        document = json.loads(BOM)
        document["components"][0]["components"] = [
            {"type": "file", "name": "first"},
            {"type": "file", "name": "second", "components": [{"type": "file", "name": "third"}]},
        ]
        document["dependencies"] = [{"ref": "first", "dependsOn": ["second"]}, {"ref": "second"}]
        addon = artifact([("bom.json", json.dumps(document).encode())])
        self.package(addon, core=artifact([("bom.json", b'{"bomFormat":"CycloneDX","specVersion":"1.6"}')]))
        rows = {row["path"]: row for row in embedded_sboms(self.archive)["artifacts"]}
        self.assertEqual(rows[ADDON]["declared_components"], 4)
        self.assertEqual(rows[ADDON]["dependency_records"], 2)
        self.assertIsNone(rows[CORE]["dependency_records"])
        self.assertEqual(rows[CORE]["declared_components"], 0)
        self.assertEqual(rows[CORE]["status"], "present")

    def test_third_party_text_with_a_lone_surrogate_is_still_read(self):
        document = json.loads(BOM)
        document["components"][0]["description"] = "\ud800 upstream text"
        raw = json.dumps(document).encode()
        self.assertIn(b"\\ud800", raw)
        self.package(artifact([("bom.json", raw)]))
        rows = {row["path"]: row for row in embedded_sboms(self.archive)["artifacts"]}
        self.assertEqual((rows[ADDON]["status"], rows[ADDON]["declared_components"]), ("present", 1))
        self.assertEqual(rows[ADDON]["bom_sha256"], sha256(raw))

    def test_uncompressed_metadata_size_boundary(self):
        limit = 4 * 1024 * 1024
        for size, expected in ((limit, "present"), (limit + 1, "invalid")):
            with self.subTest(size=size):
                body = BOM.ljust(size, b" ")
                self.package(artifact([("bom.json", body)]))
                addon = next(r for r in embedded_sboms(self.archive)["artifacts"] if r["path"] == ADDON)
                self.assertEqual(addon["status"], expected)

    def test_invalid_outer_archive_emits_no_partial_result(self):
        self.package(self.valid)
        self.archive.write_bytes(self.archive.read_bytes()[:-4])
        check = self.cli("--embedded-sboms")
        self.assertEqual(check.returncode, 1)
        self.assertEqual(check.stdout, b"")
        self.assertNotIn(b"Traceback", check.stderr)
