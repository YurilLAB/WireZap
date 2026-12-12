"""Write a CycloneDX 1.6 file inventory for a verified WireZap Linux distribution."""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sys
import tarfile
import uuid
import zlib

from .embedded_sboms import inspect_artifact


_MAX_HEADER_BYTES = 1024 * 1024
_EXTENDED_HEADER_TYPES = (
    tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE,
    tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK,
)


class _ArchiveReader(io.BufferedReader):
    # Member data is hashed in chunks. Older Pythons request extended header
    # data in one read using a length from the archive, so bound that allocation.
    def read(self, size=-1):
        if not 0 <= size <= _MAX_HEADER_BYTES:
            raise ValueError("oversized tar header")
        return super().read(size)


class _BoundedTarInfo(tarfile.TarInfo):
    # Newer Pythons read extended header data in 1 MiB chunks that pass the
    # reader bound, so check the declared size before that data is read.
    def _proc_member(self, archive):
        if self.type in _EXTENDED_HEADER_TYPES and self.size > _MAX_HEADER_BYTES:
            raise ValueError("oversized tar header")
        return super()._proc_member(archive)


def _hash(digest):
    return [{"alg": "SHA-256", "content": digest}]


def _inventory(stream, embedded_rows):
    files = {}
    entries = set()
    directories = set()
    root = None
    with tarfile.open(
        fileobj=stream, mode="r:", errors="strict", tarinfo=_BoundedTarInfo
    ) as archive:
        for member in archive:
            if len(entries) >= 100_000 or len(member.name) > 4096:
                raise ValueError("distribution inventory exceeds the entry or path limit")
            parts = member.name.split("/")
            if (
                any(part in ("", ".", "..") for part in parts)
                or "\\" in member.name
                or not member.name.isprintable()
                or member.name in entries
            ):
                raise ValueError("unsafe or duplicate archive path")
            if root is None:
                root = parts[0]
                if not re.fullmatch(r"ZAP_[A-Za-z0-9][A-Za-z0-9._+-]*", root):
                    raise ValueError("expected a ZAP_<version> distribution root")
            if parts[0] != root:
                raise ValueError("multiple distribution roots")

            entries.add(member.name)
            for index in range(1, len(parts)):
                parent = "/".join(parts[:index])
                if parent in files:
                    raise ValueError("archive file used as a directory")
                directories.add(parent)
            if member.isdir() and member.size == 0:
                directories.add(member.name)
            elif (
                member.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
                and member.sparse is None
                and member.size >= 0
                and member.name not in directories
            ):
                with archive.extractfile(member) as source:
                    is_core = len(parts) == 2 and parts[1].endswith(".jar")
                    is_addon = (
                        len(parts) == 3 and parts[1] == "plugin" and parts[2].endswith(".zap")
                    )
                    if embedded_rows is not None and (is_core or is_addon):
                        row = inspect_artifact(
                            source, member.size, member.name, "core" if is_core else "addon"
                        )
                        embedded_rows.append(row)
                        files[member.name] = row["artifact_sha256"]
                    else:
                        files[member.name] = hashlib.file_digest(source, "sha256").hexdigest()
            else:
                raise ValueError("expected an ordinary directory or regular file")

        # tarfile also stops at a bad or missing header after a valid member.
        # Verify the end marker and consume the gzip trailer to check its CRC.
        stream.seek(archive.offset)
        end_marker = bytes(2 * tarfile.BLOCKSIZE)
        if stream.read(len(end_marker)) != end_marker:
            raise ValueError("missing tar end marker")
        padding_size = 0
        for padding in iter(lambda: stream.read(64 * 1024), b""):
            if padding.strip(b"\0"):
                raise ValueError("unexpected data after the tar end marker")
            padding_size += len(padding)
        if padding_size % tarfile.BLOCKSIZE:
            raise ValueError("incomplete tar padding")

    if root is None:
        raise ValueError("empty distribution")
    version = root.removeprefix("ZAP_")
    root_jars = [name for name in files if name.count("/") == 1 and name.endswith(".jar")]
    if f"{root}/zap.sh" not in files or root_jars != [f"{root}/zap-{version}.jar"]:
        raise ValueError("expected one Linux launcher and matching core JAR")
    for folder, suffix in (("lib", ".jar"), ("plugin", ".zap")):
        if not any(path.startswith(f"{root}/{folder}/") and path.count("/") == 2
                   and path.endswith(suffix) for path in files):
            raise ValueError(f"missing packaged {folder} files")
    return version, files


def _read_archive(path, embedded_rows=None):
    with path.open("rb") as artifact:
        before = os.fstat(artifact.fileno())
        digest = hashlib.file_digest(artifact, "sha256").hexdigest()
        artifact.seek(0)
        with gzip.GzipFile(fileobj=artifact) as inflated, _ArchiveReader(inflated) as stream:
            version, files = _inventory(stream, embedded_rows)
        after = os.fstat(artifact.fileno())
        if before.st_ctime_ns != after.st_ctime_ns or before.st_size != after.st_size:
            raise ValueError("archive changed while computing its inventory")

    return digest, version, files


def embedded_sboms(path):
    rows = []
    digest, version, _ = _read_archive(path, rows)
    counts = {"present": 0, "missing": 0, "invalid": 0}
    for row in rows:
        counts[row["status"]] += 1
    return {
        "schema_version": 1,
        "archive_sha256": digest,
        "version": version,
        "counts": counts,
        "artifacts": sorted(rows, key=lambda row: row["path"]),
    }


def inventory_serial(archive_sha256):
    """The inventory's serial number: a name-based (SHA-1, version 5) UUID of the archive's SHA-256, so
    the same archive always gets the same one. Signing tools need one (actions/attest)."""
    return "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, "urn:wirezap:linux-archive:sha256:" + archive_sha256))


def package_inventory(path):
    digest, version, files = _read_archive(path)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": inventory_serial(digest),
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": "archive",
                "name": "WireZap",
                "version": version,
                "hashes": _hash(digest),
            }
        },
        "components": [
            {"type": "file", "bom-ref": f"file:{name}", "name": name, "hashes": _hash(files[name])}
            for name in sorted(files)
        ],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="Linux distribution tar.gz")
    parser.add_argument(
        "--embedded-sboms", action="store_true",
        help="report embedded CycloneDX metadata in the core JAR and add-ons",
    )
    args = parser.parse_args(argv)
    try:
        if args.embedded_sboms:
            result = embedded_sboms(args.archive)
        else:
            result = package_inventory(args.archive)
        print(json.dumps(result, indent=2))
        sys.stdout.flush()
    except (OSError, EOFError, ValueError, tarfile.TarError, zlib.error) as error:
        print(f"Could not inventory the Linux archive: {error}", file=sys.stderr)
        return 1
    if args.embedded_sboms and (result["counts"]["missing"] or result["counts"]["invalid"]):
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
