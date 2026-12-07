"""Check a generated file inventory against the Linux archive built by Gradle."""

import argparse
import hashlib
import json
import tarfile
from pathlib import Path, PurePosixPath


def verify(archive, document, archive_sha256):
    root = archive.name.removesuffix("_Linux.tar.gz")
    subject = document["metadata"]["component"]
    if (
        document["bomFormat"] != "CycloneDX"
        or document["specVersion"] != "1.6"
        or subject["type"] != "application"
        or subject["name"] != "WireZap"
        or root != "ZAP_" + subject["version"]
        or subject["hashes"] != [{"alg": "SHA-256", "content": archive_sha256}]
    ):
        raise ValueError("Inventory does not identify this Linux archive")

    files = {}
    refs = {subject["bom-ref"]}
    for component in document["components"]:
        name = component["name"]
        ref = component["bom-ref"]
        if component["type"] != "file" or name in files or ref in refs:
            raise ValueError(f"Invalid or duplicate inventory component: {name}")
        files[name] = component["hashes"]
        refs.add(ref)

    count = len(files)
    core = []
    libraries = addons = 0
    with tarfile.open(archive, "r|gz") as distribution:
        for member in distribution:
            if member.isdir():
                continue
            if not member.isfile() or member.name not in files:
                raise ValueError(f"Unexpected archive member: {member.name}")
            with distribution.extractfile(member) as content:
                digest = hashlib.file_digest(content, "sha256").hexdigest()
            if files.pop(member.name) != [{"alg": "SHA-256", "content": digest}]:
                raise ValueError(f"File checksum mismatch: {member.name}")
            path = PurePosixPath(member.name).relative_to(root)
            if path.parent == PurePosixPath(".") and path.suffix == ".jar":
                core.append(path.name)
            elif path.parent == PurePosixPath("lib") and path.suffix == ".jar":
                libraries += 1
            elif path.parent == PurePosixPath("plugin") and path.suffix == ".zap":
                addons += 1
    if files:
        raise ValueError(f"Inventory lists a file absent from the package: {next(iter(files))}")
    if len(core) != 1 or not libraries or not addons:
        raise ValueError("Expected one core JAR, runtime libraries and bundled add-ons")
    return f"Verified {count} files including {core[0]}, {libraries} runtime JARs and {addons} add-ons"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("archive_sha256", help="SHA-256 of the archive from sha256sum")
    args = parser.parse_args()
    with args.inventory.open(encoding="utf-8") as source:
        document = json.load(source)
    print(verify(args.archive, document, args.archive_sha256))


if __name__ == "__main__":
    main()
