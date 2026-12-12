#!/usr/bin/env python3
"""Check that two builds of the same sources gave the same core JAR and Linux package, byte for byte.

    check_wirezap_reproducible_build.py <first checkout> <second checkout> [--json report.json]

Each checkout must hold the outputs of ``./gradlew :zap:jarWithBom :zap:distLinux``: the core JAR that
carries the runtime BOM (``zap/build/libs/withBom/zap-*.jar``) and the Linux package
(``zap/build/distributions/ZAP_*_Linux.tar.gz``). Build the two in different directories, with the build
cache off, and with the same ``SOURCE_DATE_EPOCH``: that is what someone rebuilding a release does.

The core JAR's ``bom.json`` is also checked on its own: it must be in reproducible mode (no timestamp, the
``cdx:reproducible`` property) and its serial number must be the one its contents give (see
``bom_serial``), worked out here independently of the build's code.

When an artifact differs, the report names what differs inside it: the archive members that are missing or
changed, and for a changed member of the package that is itself an archive (the core JAR), its changed
entries. Exit 0 when everything is the same, 1 when anything differs or a check fails, 2 on usage errors.
"""

import argparse
import hashlib
import io
import json
import sys
import tarfile
import uuid
import zipfile
from pathlib import Path

ARTIFACTS = {
    "core_jar": "zap/build/libs/withBom/zap-*.jar",
    "linux_package": "zap/build/distributions/ZAP_*_Linux.tar.gz",
}
REPRODUCIBLE_PROPERTY = "cdx:reproducible"
# What every build records as the sources' origin, whatever the checkout's git remote is.
REPOSITORY = "https://github.com/YurilLAB/WireZap"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def find(root, pattern):
    """The one artifact that matches the pattern under the checkout, or an error."""
    matches = sorted(p for p in Path(root).glob(pattern) if p.is_file())
    if len(matches) != 1:
        raise ValueError(f"expected one {pattern} under {root}, found {len(matches)}")
    return matches[0]


def bom_serial(bom, coordinates):
    """The serial number the build gives a BOM: a name-based (MD5, version 3) UUID of the coordinates and
    the SHA-256 of the BOM, without its serial number, written as compact JSON."""
    content = {key: value for key, value in bom.items() if key != "serialNumber"}
    compact = json.dumps(content, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    name = f"{coordinates};sha256={sha256(compact)}"
    return "urn:uuid:" + str(uuid.UUID(bytes=_md5_uuid_bytes(name.encode("utf-8"))))


def _md5_uuid_bytes(name):
    # java.util.UUID.nameUUIDFromBytes: MD5 of the name with no namespace, version 3, IETF variant.
    digest = bytearray(hashlib.md5(name, usedforsecurity=False).digest())
    digest[6] = (digest[6] & 0x0F) | 0x30
    digest[8] = (digest[8] & 0x3F) | 0x80
    return bytes(digest)


def check_bom(jar_bytes):
    """Problems with the core JAR's BOM, an empty list when it is in reproducible mode."""
    with zipfile.ZipFile(io.BytesIO(jar_bytes)) as jar:
        if "bom.json" not in jar.namelist():
            return ["the core JAR has no bom.json"]
        bom = json.loads(jar.read("bom.json"))
    problems = []
    metadata = bom.get("metadata", {})
    if "timestamp" in metadata:
        problems.append("the BOM has a build timestamp")
    properties = {p.get("name"): p.get("value") for p in metadata.get("properties", []) if isinstance(p, dict)}
    if properties.get(REPRODUCIBLE_PROPERTY) != "enabled":
        problems.append(f"the BOM has no {REPRODUCIBLE_PROPERTY}=enabled property")
    component = metadata.get("component", {})
    vcs = [r.get("url") for r in component.get("externalReferences", [])
           if isinstance(r, dict) and r.get("type") == "vcs"]
    if vcs != [REPOSITORY]:
        problems.append(f"the BOM names {vcs or 'no'} source repository, not [{REPOSITORY!r}]: "
                        "a build must not record where its checkout came from")
    coordinates = f"{component.get('group')}:{component.get('name')}:{component.get('version')}"
    expected = bom_serial(bom, coordinates)
    if bom.get("serialNumber") != expected:
        problems.append(f"the BOM serial number {bom.get('serialNumber')} is not {expected}, "
                        "the one its contents give")
    return problems


def zip_entries(data):
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return {info.filename: (sha256(archive.read(info)), info.date_time, info.external_attr)
                for info in archive.infolist()}


def tar_entries(data):
    entries = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as archive:
        for member in archive:
            content = archive.extractfile(member).read() if member.isfile() else b""
            entries[member.name] = (sha256(content), member.mtime, member.mode, member.uid, member.gid,
                                    member.uname, member.gname, member.type)
    return entries


def compare_members(first, second):
    """Members only in one archive, and members that differ, in name order."""
    return {
        "only_in_first": sorted(set(first) - set(second)),
        "only_in_second": sorted(set(second) - set(first)),
        "changed": sorted(name for name in set(first) & set(second) if first[name] != second[name]),
    }


def compare_artifact(kind, first, second):
    a, b = first.read_bytes(), second.read_bytes()
    result = {"artifact": kind, "first": str(first), "second": str(second), "first_sha256": sha256(a),
              "second_sha256": sha256(b), "same": a == b}
    if a == b:
        return result
    if kind == "core_jar":
        result["members"] = compare_members(zip_entries(a), zip_entries(b))
    else:
        entries_a, entries_b = tar_entries(a), tar_entries(b)
        members = compare_members(entries_a, entries_b)
        nested = {}
        with tarfile.open(fileobj=io.BytesIO(a), mode="r:*") as ta, \
                tarfile.open(fileobj=io.BytesIO(b), mode="r:*") as tb:
            for name in members["changed"]:
                # Look inside an archive only when its bytes differ, not just its time or mode.
                if not name.endswith((".jar", ".zap", ".zip")) or entries_a[name][0] == entries_b[name][0]:
                    continue
                ma, mb = ta.getmember(name), tb.getmember(name)
                if ma.isfile() and mb.isfile():
                    try:
                        nested[name] = compare_members(zip_entries(ta.extractfile(ma).read()),
                                                       zip_entries(tb.extractfile(mb).read()))
                    except zipfile.BadZipFile:
                        nested[name] = "not a ZIP archive"
        result["members"] = members
        if nested:
            result["nested"] = nested
    return result


def check(first_root, second_root):
    report = {"artifacts": [], "bom_problems": []}
    for kind, pattern in ARTIFACTS.items():
        report["artifacts"].append(compare_artifact(kind, find(first_root, pattern), find(second_root, pattern)))
    report["bom_problems"] = check_bom(find(first_root, ARTIFACTS["core_jar"]).read_bytes())
    report["reproducible"] = all(a["same"] for a in report["artifacts"]) and not report["bom_problems"]
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    parser.add_argument("--json", type=Path, help="also write the report to this file")
    args = parser.parse_args(argv)
    try:
        report = check(args.first, args.second)
    except (OSError, ValueError, tarfile.TarError, zipfile.BadZipFile) as error:
        print(f"reproducible build check: {error}", file=sys.stderr)
        return 2
    text = json.dumps(report, indent=2, sort_keys=True)
    if args.json is not None:
        args.json.write_text(text + "\n", encoding="utf-8")
    for artifact in report["artifacts"]:
        state = "same" if artifact["same"] else "DIFFERENT"
        print(f"{artifact['artifact']}: {state} ({artifact['first_sha256']})")
        if not artifact["same"]:
            print(json.dumps({k: artifact[k] for k in ("members", "nested") if k in artifact}, indent=2))
    for problem in report["bom_problems"]:
        print(f"bom.json: {problem}")
    print("REPRODUCIBLE" if report["reproducible"] else "NOT REPRODUCIBLE")
    return 0 if report["reproducible"] else 1


if __name__ == "__main__":
    sys.exit(main())
