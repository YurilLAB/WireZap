"""Check embedded BOM coverage against the core and add-ons in the built Linux tarball."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path, PurePosixPath
import shutil
import tarfile
from tempfile import TemporaryFile
from zipfile import ZipFile


def check_document(component, row):
    raw = component.read("bom.json")
    if row.get("bom_sha256") != hashlib.sha256(raw).hexdigest():
        raise ValueError("Wrong embedded BOM digest")
    document = json.loads(raw.decode("utf-8-sig"))
    components = list(document.get("components", []))
    count = 0
    while components:
        count += 1
        components.extend(components.pop().get("components", []))
    records = len(document["dependencies"]) if "dependencies" in document else None
    if (document.get("bomFormat") != "CycloneDX" or row["spec_version"] != document["specVersion"]
            or row["declared_components"] != count or row["dependency_records"] != records):
        raise ValueError("Wrong embedded BOM declarations")


class _HashingReader:
    """Hash exactly the bytes that tarfile reads, plus any remainder, in one pass."""

    def __init__(self, stream):
        self.stream = stream
        self.digest = hashlib.sha256()

    def read(self, size=-1):
        data = self.stream.read(size)
        self.digest.update(data)
        return data


def verify(archive, coverage, archive_sum):
    version = coverage["version"]
    root = "ZAP_" + version
    if archive.name != root + "_Linux.tar.gz" or archive_sum != coverage["archive_sha256"]:
        raise ValueError("Embedded coverage belongs to a different Linux archive")
    with archive.open("rb") as stream:
        reader = _HashingReader(stream)
        summary = _verify_components(reader, coverage, root, version)
        while reader.read(1024 * 1024):
            pass
    if reader.digest.hexdigest() != archive_sum:
        raise ValueError("The archive does not have the expected SHA-256 digest")
    return summary


def _verify_components(stream, coverage, root, version):
    rows = {row["path"]: row for row in coverage["artifacts"]}
    if len(rows) != len(coverage["artifacts"]):
        raise ValueError("Duplicate coverage row")

    counts = Counter()
    found_core = False
    with tarfile.open(fileobj=stream, mode="r|gz") as package:
        for member in package:
            path = PurePosixPath(member.name)
            if member.name == f"{root}/zap-{version}.jar":
                kind = "core"
                found_core = True
            elif path.parent == PurePosixPath(root, "plugin") and path.suffix == ".zap":
                kind = "addon"
            else:
                continue
            row = rows.pop(member.name)
            if row["status"] not in {"missing", "present"} or not member.isfile():
                raise ValueError(f"Unreadable component or embedded BOM for {path}")
            with package.extractfile(member) as content, TemporaryFile() as copy:
                shutil.copyfileobj(content, copy)
                copy.seek(0)
                digest = hashlib.file_digest(copy, "sha256").hexdigest()
                if row["artifact_sha256"] != digest or row["kind"] != kind:
                    raise ValueError(f"Wrong component identity for {path}")
                copy.seek(0)
                with ZipFile(copy) as component:
                    names = component.namelist()
                    if "bom.json" in names:
                        if names.count("bom.json") != 1:
                            raise ValueError(f"Ambiguous BOM in {path}")
                        if component.getinfo("bom.json").file_size > 4 * 1024 * 1024:
                            raise ValueError(f"Embedded BOM exceeds the coverage limit for {path}")
                        check_document(component, row)
                        expected = "present"
                    else:
                        expected = "missing"
            if row["status"] != expected or (kind == "core" and expected != "present"):
                raise ValueError(f"Unexpected embedded BOM status for {path}")
            counts[expected] += 1
    expected_counts = {key: counts[key] for key in ("present", "missing", "invalid")}
    if not found_core or counts.total() < 2 or rows or coverage["counts"] != expected_counts:
        raise ValueError("Incomplete component set or incorrect coverage counts")
    return f"Embedded BOMs verified for {counts['present']} of {counts.total()} core and add-on archives ({counts['missing']} missing)."


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("coverage", type=Path)
    parser.add_argument("archive_sha256")
    args = parser.parse_args()
    print(verify(args.archive, json.loads(args.coverage.read_bytes()), args.archive_sha256))


if __name__ == "__main__":
    main()
