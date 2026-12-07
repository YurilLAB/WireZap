"""Coverage-guided model of package and embedded BOM identities and status."""

import gzip
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import zipfile

import atheris

with atheris.instrument_imports():
    from tools.wirezap.package_inventory import embedded_sboms

from test_wirezap_package_inventory import ADDON, CORE, LAUNCHER, LIB, make_tar
from test_wirezap_package_sboms import artifact, sha256


def check_input(path, data):
    source = atheris.FuzzedDataProvider(data)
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


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Package SBOM fuzzing requires Python assertions.")
    with TemporaryDirectory() as directory:
        path = Path(directory, "preview.tar.gz")
        atheris.Setup(sys.argv, lambda data: check_input(path, data), enable_python_coverage=True)
        atheris.Fuzz()
