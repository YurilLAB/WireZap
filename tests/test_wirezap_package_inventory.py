import gzip
import hashlib
import io
import json
from pathlib import Path
import random
import re
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest

from tools.wirezap.package_inventory import package_inventory


ROOT = "ZAP_2.18.0-SNAPSHOT"
LAUNCHER = f"{ROOT}/zap.sh"
CORE = f"{ROOT}/zap-2.18.0-SNAPSHOT.jar"
ADDON = f"{ROOT}/plugin/example-release-1.zap"
LIB = f"{ROOT}/lib/base.jar"
BASE = [(LAUNCHER, b"launcher"), (CORE, b"core"), (LIB, b"library"), (ADDON, b"addon")]


def make_tar(entries):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as archive:
        for name, value in entries:
            member = tarfile.TarInfo(name)
            if isinstance(value, tuple):
                member.type, member.linkname = value
                archive.addfile(member)
            else:
                member.size = len(value)
                archive.addfile(member, io.BytesIO(value))
    return data.getvalue()


def digest(data):
    return [{"alg": "SHA-256", "content": hashlib.sha256(data).hexdigest()}]


class PackageInventoryTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.archive = Path(folder.name, "preview.tar.gz")

    def inventory(self, entries):
        self.archive.write_bytes(gzip.compress(make_tar(entries), mtime=0))
        return package_inventory(self.archive)

    def cli(self):
        return subprocess.run(
            [sys.executable, "-m", "tools.wirezap.package_inventory", str(self.archive)],
            capture_output=True,
        )

    def test_exact_bytes_every_file_stable_order_and_cli(self):
        entries = [*BASE, (f"{ROOT}/empty", b""), (f"{ROOT}/lib/core.jar", b"core"),
                   (f"{ROOT}/plugin", (tarfile.DIRTYPE, "")), (f"{ROOT}/Café Paris", b"x")]
        report = self.inventory(entries)
        self.assertEqual(self.inventory(entries[::-1])["components"], report["components"])
        self.assertEqual(len(report["components"]), 7)
        self.assertEqual(report["specVersion"], "1.6")
        self.assertEqual(report["bomFormat"], "CycloneDX")
        contents = dict(entries)
        current = self.cli()
        self.assertEqual(current.returncode, 0, current.stderr)
        self.assertEqual(self.cli().stdout, current.stdout)
        parsed = json.loads(current.stdout)
        self.assertEqual(parsed, package_inventory(self.archive))
        self.assertEqual(parsed["metadata"]["component"], {
            "type": "application", "name": "WireZap", "version": "2.18.0-SNAPSHOT",
            "bom-ref": "archive", "hashes": digest(self.archive.read_bytes())})
        self.assertEqual(
            parsed["components"],
            [{"type": "file", "name": path, "bom-ref": "file:" + path,
              "hashes": digest(contents[path])}
             for path in sorted(contents) if isinstance(contents[path], bytes)])

    def test_ambiguous_paths_and_special_members_are_rejected(self):
        extras = [
            [(LAUNCHER, b"other")], [(f"{LAUNCHER}/child", b"child")],
            [(f"{ROOT}/plugin", b"shadow")], [(f"{ROOT}/lib/child", b"x"), (f"{ROOT}/lib", b"y")],
            [(f"{ROOT}/plugin", (tarfile.DIRTYPE, ""))] * 2,
        ]
        extras += [[(f"{ROOT}/a", (kind, LAUNCHER))]
                   for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE, tarfile.CHRTYPE)]
        extras += [[(name, b"x")] for name in
                   ("/elsewhere", "other/file", f"{ROOT}/../file", f"{ROOT}/./file",
                    f"{ROOT}//file", f"{ROOT}/path\\name", f"{ROOT}/line\nbreak")]
        for extra in extras:
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                self.inventory(BASE + extra)

    def test_requires_one_linux_distribution(self):
        with self.assertRaises(ValueError):
            self.inventory([])
        for index, (name, _) in enumerate(BASE):
            with self.subTest(missing=name), self.assertRaises(ValueError):
                self.inventory(BASE[:index] + BASE[index + 1:])
        for old, new in ((CORE, f"{ROOT}/zap-previous.jar"), (ADDON, f"{ROOT}/lib/add-on.zap")):
            entries = [(new if name == old else name, contents) for name, contents in BASE]
            with self.subTest(relocated=old), self.assertRaises(ValueError):
                self.inventory(entries)
        with self.assertRaises(ValueError):
            self.inventory(BASE + [(f"{ROOT}/zap-extra.jar", b"x")])

    def test_large_files_are_hashed_and_oversized_header_is_refused(self):
        contents = bytes(2 * 1024 * 1024)
        name = f"{ROOT}/lib/large.jar"
        report = self.inventory(BASE + [(name, contents)])
        hashes = {row["name"]: row["hashes"] for row in report["components"]}
        self.assertEqual(hashes[name], digest(contents))

        for kind in (tarfile.XHDTYPE, tarfile.GNUTYPE_LONGNAME):
            header = tarfile.TarInfo("ExtendedHeader")
            header.type = kind
            header.size = 4 * 1024 * 1024
            self.archive.write_bytes(gzip.compress(header.tobuf() + bytes(1024), mtime=0))
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "oversized tar header"):
                package_inventory(self.archive)

    def test_cli_fails_without_emitting_a_partial_inventory(self):
        tar = make_tar(BASE)
        end = 2 * len(BASE) * tarfile.BLOCKSIZE
        gz = gzip.compress(tar, mtime=0)
        bad_crc = gz[:-8] + bytes(4) + gz[-4:]
        cases = [b"", b"not gzip", gz[:-1], bad_crc, gz + b"extra bytes",
                 gzip.compress(tar[:end]), gzip.compress(tar[:end + tarfile.BLOCKSIZE]),
                 gzip.compress(tar[:end] + b"bad header" + tar[end + 10:]),
                 gzip.compress(tar + tar), gzip.compress(tar + b"\0")]
        for case in cases:
            with self.subTest(length=len(case)):
                self.archive.write_bytes(case)
                process = self.cli()
                self.assertNotEqual(process.returncode, 0)
                self.assertEqual(process.stdout, b"")
                self.assertNotIn(b"Traceback", process.stderr)

    def test_inventory_meets_the_cyclonedx_1_6_schema_rules_for_its_fields(self):
        # From the official bom-1.6.schema.json: closed objects (additionalProperties false),
        # required fields, the component type and hash algorithm enums, the hash content
        # pattern and unique bom-ref values that do not start with the BOM-Link prefix.
        names = [f"{ROOT}/lib/{name}" for name in ("a b.jar", "Café.jar", "urn:cdx:x.jar")]
        report = self.inventory(BASE + [(name, name.encode()) for name in names])
        hex_digest = re.compile(r"[a-f0-9]{64}")
        self.assertEqual(set(report),
                         {"bomFormat", "specVersion", "serialNumber", "version", "metadata", "components"})
        self.assertEqual((report["bomFormat"], report["specVersion"], report["version"]), ("CycloneDX", "1.6", 1))
        # The schema's pattern for a serial number (RFC 4122 URN); signing tools require one.
        self.assertRegex(report["serialNumber"],
                         r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
        # Derived from the archive: the same archive, the same serial; another archive, another.
        self.assertEqual(report["serialNumber"], self.inventory(BASE + [(name, name.encode()) for name in names])[
            "serialNumber"])
        self.assertNotEqual(report["serialNumber"], self.inventory(BASE)["serialNumber"])
        self.assertEqual(set(report["metadata"]), {"component"})
        subjects = [report["metadata"]["component"], *report["components"]]
        for component in subjects:
            self.assertEqual(set(component), {"type", "bom-ref", "name", "version", "hashes"}
                             if component is subjects[0] else {"type", "bom-ref", "name", "hashes"})
            self.assertIn(component["type"], ("application", "file"))
            self.assertTrue(component["name"] and component["bom-ref"])
            self.assertFalse(component["bom-ref"].startswith("urn:cdx:"))
            (hash_row,) = component["hashes"]
            self.assertEqual(set(hash_row), {"alg", "content"})
            self.assertEqual(hash_row["alg"], "SHA-256")
            self.assertRegex(hash_row["content"], hex_digest)
        refs = [component["bom-ref"] for component in subjects]
        self.assertEqual(len(refs), len(set(refs)))

    def test_release_check_rejects_changed_missing_extra_or_relabelled_files(self):
        from check_wirezap_package_inventory import verify

        self.archive = self.archive.with_name(ROOT + "_Linux.tar.gz")
        entries = BASE + [(f"{ROOT}/README", b"readme"), (f"{ROOT}/plugin", (tarfile.DIRTYPE, ""))]
        document = self.inventory(entries)
        original = self.archive.read_bytes()
        archive_sha256 = hashlib.sha256(original).hexdigest()
        self.assertIn("Verified 5 files", verify(self.archive, document, archive_sha256))

        def edited(change):
            changed = json.loads(json.dumps(document))
            change(changed, changed["components"])
            return changed

        extra = {"type": "file", "bom-ref": f"file:{ROOT}/extra", "name": f"{ROOT}/extra",
                 "hashes": digest(b"extra")}
        inventories = {
            "missing file": edited(lambda d, rows: rows.pop()),
            "extra file": edited(lambda d, rows: rows.append(extra)),
            "directory listed as file": edited(lambda d, rows: rows.append(
                {**extra, "name": f"{ROOT}/plugin", "bom-ref": "file:dir"})),
            "duplicate file": edited(lambda d, rows: rows.append(dict(rows[0], **{"bom-ref": "x"}))),
            "duplicate reference": edited(lambda d, rows: rows.append(dict(extra, **{"bom-ref": "archive"}))),
            "changed digest": edited(lambda d, rows: rows[0].update(hashes=digest(b"other"))),
            "additional digest": edited(lambda d, rows: rows[0]["hashes"].append(
                {"alg": "SHA-512", "content": "0" * 128})),
            "wrong component type": edited(lambda d, rows: rows[0].update(type="library")),
            "wrong version": edited(lambda d, rows: d["metadata"]["component"].update(version="2.18.0")),
            "wrong archive digest": edited(lambda d, rows: d["metadata"]["component"].update(
                hashes=digest(b"other archive"))),
            "wrong specification": edited(lambda d, rows: d.update(specVersion="1.5")),
            "no serial number": edited(lambda d, rows: d.pop("serialNumber")),
            "another archive's serial number": edited(lambda d, rows: d.update(
                serialNumber="urn:uuid:00000000-0000-5000-8000-000000000000")),
        }
        for label, inventory in inventories.items():
            with self.subTest(label=label), self.assertRaises((ValueError, KeyError)):
                verify(self.archive, inventory, archive_sha256)

        # The same inventory against a rewritten archive and that archive's own digest.
        archives = {
            "extra file": entries + [(f"{ROOT}/extra", b"extra")],
            "missing file": entries[1:],
            "changed file": [(LAUNCHER, b"launcher!"), *entries[1:]],
            "file replaced by link": [(LAUNCHER, (tarfile.SYMTYPE, "zap-2.18.0-SNAPSHOT.jar")),
                                      *entries[1:]],
            "duplicate file": entries + [entries[0]],
        }
        for label, changed in archives.items():
            with self.subTest(archive=label):
                self.archive.write_bytes(gzip.compress(make_tar(changed), mtime=0))
                current = hashlib.sha256(self.archive.read_bytes()).hexdigest()
                with self.assertRaises(ValueError):
                    verify(self.archive, document, current)
        # A reordered archive has the same files but different bytes. Only its digest differs.
        self.archive.write_bytes(gzip.compress(make_tar(entries[::-1]), mtime=0))
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            verify(self.archive, document, archive_sha256)
        self.assertEqual(self.inventory(entries[::-1])["components"], document["components"])
        # The caller's digest must also be the one that the inventory records.
        self.archive.write_bytes(original)
        with self.assertRaisesRegex(ValueError, "does not identify"):
            verify(self.archive, document, hashlib.sha256(b"other").hexdigest())

    def test_seeded_inventories_match_independent_digest_and_order(self):
        rng = random.Random(299082)
        for case in range(40):
            files = dict(BASE)
            for index in range(rng.randrange(1, 24)):
                leaf = rng.choice(("a", "b", "é", "c d"))
                files[f"{ROOT}/lib/{index}/{leaf}"] = rng.randbytes(
                    rng.choice((0, 1, 511, 512, 513, 1024))
                )
            entries = list(files.items())
            rng.shuffle(entries)
            components = self.inventory(entries)["components"]
            with self.subTest(case=case):
                self.assertEqual([c["name"] for c in components], sorted(files))
                self.assertEqual([c["hashes"] for c in components],
                                 [digest(files[path]) for path in sorted(files)])
                self.assertEqual(len({c["bom-ref"] for c in components}), len(files))
