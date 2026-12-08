"""Coverage-guided model of package and embedded BOM identities and status."""

import copy
import gzip
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import zipfile

import atheris

with atheris.instrument_imports():
    from tools.wirezap.package_inventory import embedded_sboms, package_inventory

# Import tarfile only after the instrumented block, so that its coverage still guides fuzzing.
import tarfile  # noqa: E402

from check_wirezap_package_inventory import verify
from test_wirezap_package_inventory import ADDON, CORE, LAUNCHER, LIB, ROOT, make_tar
from test_wirezap_package_sboms import artifact, sha256


# Optional shipped files. None is a root JAR or a packaged add-on, so the BOM rows stay fixed.
OPTIONAL_FILES = [f"{ROOT}/{name}" for name in (
    "README", "lib/extra.jar", "scripts/templates/a b.js", "license/Café.txt",
    "db/hsqldb.properties", "xml/log4j2.properties",
)]
EXTRA_NAMES = [*OPTIONAL_FILES, f"{ROOT}/plugin/other-release-1.zap", f"{ROOT}/zap.bat"]


def hashes(contents):
    return [{"alg": "SHA-256", "content": sha256(contents)}]


def check_inventory(path, entries, mutation, row_index, position):
    """The checker accepts the generated inventory and rejects any changed, missing or extra file."""
    compressed = path.read_bytes()
    document = package_inventory(path)
    files = dict(entries)
    assert document["metadata"]["component"] == {
        "type": "application", "bom-ref": "archive", "name": "WireZap",
        "version": ROOT.removeprefix("ZAP_"), "hashes": hashes(compressed),
    }
    assert document["components"] == [
        {"type": "file", "bom-ref": f"file:{name}", "name": name, "hashes": hashes(files[name])}
        for name in sorted(files)
    ]
    verify(path, document, sha256(compressed))

    changed = copy.deepcopy(document)
    rows = changed["components"]
    row = rows[row_index % len(rows)]
    unused = [name for name in EXTRA_NAMES if name not in files]
    archive_change = None
    if mutation == 0:
        rows.remove(row)
    elif mutation == 1:
        rows.append({**row, "name": unused[0], "bom-ref": "file:" + unused[0]})
    elif mutation == 2:
        rows.append(copy.deepcopy(row))
    elif mutation == 3:
        digest = row["hashes"][0]["content"]
        row["hashes"][0]["content"] = ("0" if digest[0] != "0" else "1") + digest[1:]
    elif mutation == 4:
        row["hashes"].append({"alg": "SHA-512", "content": "0" * 128})
    elif mutation == 5:
        row["type"] = "library"
    elif mutation == 6:
        changed["metadata"]["component"]["hashes"][0]["content"] = row["hashes"][0]["content"]
    elif mutation == 7:
        changed["metadata"]["component"]["version"] += ".1"
    else:
        # Rewrite the archive and keep the earlier inventory: a new, missing or changed file.
        archive_change = list(entries)
        if mutation == 8:
            archive_change.insert(position % (len(entries) + 1), (unused[0], b"extra"))
        elif mutation == 9:
            archive_change.remove(next(entry for entry in entries if entry[0] == row["name"]))
        else:
            archive_change = [(name, contents + b"!" if name == row["name"] else contents)
                              for name, contents in entries]
    if archive_change is not None:
        path.write_bytes(gzip.compress(make_tar(archive_change), mtime=0))
    current = sha256(path.read_bytes())
    try:
        verify(path, changed, current if archive_change is not None else sha256(compressed))
    except (ValueError, KeyError, tarfile.TarError):
        return
    raise AssertionError(f"The inventory check accepted mutation {mutation}")


def check_input(path, data):
    source = atheris.FuzzedDataProvider(data)
    # Inventory choices come first so that short inputs still reach every inventory mutation.
    inventory = [source.ConsumeIntInRange(0, 10), source.ConsumeIntInRange(0, 63), source.ConsumeIntInRange(0, 63)]
    extras = [extra for extra in OPTIONAL_FILES if source.ConsumeBool()]
    mode = source.ConsumeIntInRange(0, 7)
    reverse = source.ConsumeBool()
    codec = zipfile.ZIP_DEFLATED if source.ConsumeBool() else zipfile.ZIP_STORED
    count = source.ConsumeIntInRange(0, 5)
    name = source.ConsumeBytes(32).hex()
    version = source.PickValueInList(["1.2", "1.3", "1.4", "1.5", "1.6", "1.7"])
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": version,
        "version": 1,
        "components": [{"type": "library", "name": f"{name}-{i}", "version": "1"} for i in range(count)],
    }
    valid = json.dumps(document, ensure_ascii=True).encode()
    content = valid
    location = "bom.json"
    expected = "present"
    if mode == 1:
        location = source.PickValueInList(["BOM.JSON", "./bom.json", "META-INF/bom.json"])
        expected = "missing"
    elif mode == 2:
        content += b"!"
        expected = "invalid"
    elif mode == 3:
        content = valid.replace(b'"CycloneDX"', b'null')
        expected = "invalid"
    elif mode == 4:
        document["components"] = [{"name": name}]
        content = json.dumps(document).encode()
        expected = "invalid"
    elif mode == 5:
        content = b"\xff" + content
        expected = "invalid"
    elif mode == 6:
        document["dependencies"] = [{"ref": 1}]
        content = json.dumps(document).encode()
        expected = "invalid"
    addon = artifact([(location, content), ("resource.txt", name.encode())], compression=codec)
    if mode == 7:
        addon = addon[:-22]
        expected = "invalid"
    core = artifact([("bom.json", valid)])
    ordering = [(CORE, core), (ADDON, addon), (LIB, addon), (LAUNCHER, name.encode())]
    ordering += [(extra, extra.encode() * count) for extra in extras]
    if reverse:
        ordering.reverse()
    compressed = gzip.compress(make_tar(ordering), mtime=0)
    path.write_bytes(compressed)
    report = embedded_sboms(path)
    assert report["archive_sha256"] == sha256(compressed)
    rows = {row["path"]: row for row in report["artifacts"]}
    assert set(rows) == {CORE, ADDON}
    assert rows[CORE]["artifact_sha256"] == sha256(core)
    assert rows[CORE]["bom_sha256"] == sha256(valid)
    assert rows[CORE]["declared_components"] == count
    row = rows[ADDON]
    assert row["status"] == expected and row["artifact_sha256"] == sha256(addon)
    assert report["counts"] == {
        "present": 1 + int(expected == "present"),
        "missing": int(expected == "missing"),
        "invalid": int(expected == "invalid"),
    }
    if expected == "present":
        assert row["bom_sha256"] == sha256(valid)
        assert row["declared_components"] == count and row["spec_version"] == version
    else:
        assert "declared_components" not in row and "bom_sha256" not in row
    check_inventory(path, ordering, *inventory)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Package SBOM fuzzing requires Python assertions.")
    with TemporaryDirectory() as directory:
        path = Path(directory, ROOT + "_Linux.tar.gz")
        atheris.Setup(sys.argv, lambda data: check_input(path, data), enable_python_coverage=True)
        atheris.Fuzz()
