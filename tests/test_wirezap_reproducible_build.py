"""The reproducible build check: the BOM's serial number, its reproducible mode, and what it reports when two
builds differ."""

import io
import json
import tarfile
import unittest
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory

import check_wirezap_reproducible_build as check

COORDINATES = "org.zaproxy:zap:2.18.0-SNAPSHOT"


def bom(**changes):
    document = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"tools": {"components": [{"name": "cyclonedx-gradle-plugin", "version": "2.2.0"}]},
                     "component": {"group": "org.zaproxy", "name": "zap", "version": "2.18.0-SNAPSHOT",
                                   "externalReferences": [{"type": "vcs", "url": check.REPOSITORY}]},
                     "properties": [{"name": "cdx:reproducible", "value": "enabled"}]},
        "components": [{"name": "jsoup", "version": "1.18.3", "description": "HTML parser – é"}],
    }
    document.update(changes)
    serial = check.bom_serial(document, COORDINATES)
    ordered = {}
    for key, value in document.items():
        ordered[key] = value
        if key == "specVersion":
            ordered["serialNumber"] = serial
    return ordered


def jar(entries, date=(1980, 2, 1, 0, 0, 0)):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        for name, data in entries:
            archive.writestr(zipfile.ZipInfo(name, date), data)
    return out.getvalue()


def package(members, mtime=0):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as archive:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size, info.mtime, info.mode = len(data), mtime, 0o644
            archive.addfile(info, io.BytesIO(data))
    return out.getvalue()


def checkout(root, core, linux):
    (root / "zap/build/libs/withBom").mkdir(parents=True)
    (root / "zap/build/distributions").mkdir(parents=True)
    (root / "zap/build/libs/withBom/zap-2.18.0-SNAPSHOT.jar").write_bytes(core)
    (root / "zap/build/distributions/ZAP_2.18.0-SNAPSHOT_Linux.tar.gz").write_bytes(linux)
    return root


class SerialTest(unittest.TestCase):
    def test_the_serial_number_is_java_name_based_uuid_of_the_coordinates_and_digest(self):
        # java.util.UUID.nameUUIDFromBytes("org.zaproxy:zap:2.18.0-SNAPSHOT;sha256=abc" in UTF-8), from Java 17.
        self.assertEqual(str(check.uuid.UUID(bytes=check._md5_uuid_bytes(
            (COORDINATES + ";sha256=abc").encode()))), "101e9581-ea58-383f-bc0c-9730d0eaa526")

    def test_same_contents_give_the_same_serial_and_any_change_a_new_one(self):
        self.assertEqual(bom()["serialNumber"], bom()["serialNumber"])
        self.assertNotEqual(bom()["serialNumber"], bom(version=2)["serialNumber"])
        self.assertNotEqual(check.bom_serial(bom(), COORDINATES), check.bom_serial(bom(), "org.zaproxy:zap:2.18.0"))
        # The serial number in the document is not part of what it is computed from.
        self.assertEqual(check.bom_serial({**bom(), "serialNumber": "urn:uuid:x"}, COORDINATES),
                         bom()["serialNumber"])


class BomTest(unittest.TestCase):
    def problems(self, document):
        return check.check_bom(jar([("bom.json", json.dumps(document).encode())]))

    def test_a_reproducible_bom_passes(self):
        self.assertEqual(self.problems(bom()), [])

    def test_a_timestamp_a_missing_property_or_a_random_serial_is_reported(self):
        timed = bom()
        timed["metadata"] = {**timed["metadata"], "timestamp": "2026-12-11T07:00:00Z"}
        self.assertIn("the BOM has a build timestamp", self.problems(timed))
        plain = bom()
        plain["metadata"] = {k: v for k, v in plain["metadata"].items() if k != "properties"}
        self.assertTrue(any("cdx:reproducible" in p for p in self.problems(plain)))
        random = {**bom(), "serialNumber": "urn:uuid:47bd57fc-7ee1-45da-a482-8fa88094e455"}
        self.assertTrue(any("not urn:uuid:" in p for p in self.problems(random)))
        self.assertEqual(check.check_bom(jar([("other.txt", b"x")])), ["the core JAR has no bom.json"])

    def test_a_bom_that_records_the_checkouts_remote_is_reported(self):
        # The CycloneDX plugin wrote `git remote get-url origin`: a fork's clone built other bytes.
        for refs in ([{"type": "vcs", "url": "/repo"}], [{"type": "vcs", "url": "ssh://git@example.invalid/f.git"}],
                     [], [{"type": "vcs", "url": check.REPOSITORY}, {"type": "vcs", "url": "/repo"}]):
            document = bom()
            document["metadata"] = {**document["metadata"],
                                    "component": {**document["metadata"]["component"], "externalReferences": refs}}
            document = bom(metadata=document["metadata"])
            self.assertTrue(any("source repository" in p for p in self.problems(document)), refs)


class CompareTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.core = jar([("bom.json", json.dumps(bom()).encode()), ("org/A.class", b"\xca\xfe")])

    def run_check(self, second_core, second_linux):
        first = checkout(self.root / "a", self.core, package([("ZAP/zap.jar", self.core), ("ZAP/zap.sh", b"#!")]))
        second = checkout(self.root / "b", second_core, second_linux)
        return check.check(first, second)

    def test_the_same_bytes_are_reproducible(self):
        report = self.run_check(self.core, package([("ZAP/zap.jar", self.core), ("ZAP/zap.sh", b"#!")]))
        self.assertTrue(report["reproducible"])
        self.assertEqual([a["same"] for a in report["artifacts"]], [True, True])

    def test_a_changed_entry_is_named_in_the_jar_and_inside_the_package(self):
        other = jar([("bom.json", json.dumps(bom()).encode()), ("org/A.class", b"\xca\xfe")],
                    date=(2026, 12, 11, 7, 0, 0))
        report = self.run_check(other, package([("ZAP/zap.jar", other), ("ZAP/zap.sh", b"#!")]))
        self.assertFalse(report["reproducible"])
        core, linux = report["artifacts"]
        self.assertEqual(core["members"]["changed"], ["bom.json", "org/A.class"])
        self.assertEqual(linux["members"], {"only_in_first": [], "only_in_second": [], "changed": ["ZAP/zap.jar"]})
        self.assertEqual(linux["nested"]["ZAP/zap.jar"]["changed"], ["bom.json", "org/A.class"])

    def test_a_package_member_time_or_a_missing_file_is_a_difference(self):
        report = self.run_check(self.core, package([("ZAP/zap.jar", self.core)], mtime=1765436400))
        linux = report["artifacts"][1]
        self.assertEqual(linux["members"]["only_in_first"], ["ZAP/zap.sh"])
        self.assertEqual(linux["members"]["changed"], ["ZAP/zap.jar"])
        self.assertNotIn("nested", linux)  # the JAR's bytes are the same; only its time in the package differs

    def test_a_missing_artifact_is_a_usage_error(self):
        first = checkout(self.root / "a", self.core, package([]))
        (self.root / "b").mkdir()
        self.assertEqual(check.main([str(first), str(self.root / "b")]), 2)


if __name__ == "__main__":
    unittest.main()
