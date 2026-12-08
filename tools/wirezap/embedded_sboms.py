"""Read the root bom.json used by the packaged ZAP core and add-on loader."""

import hashlib
import io
import stat
import struct
import tempfile
import zipfile
import zlib

from .json_input import decode_json, read_bytes


MAX_ARTIFACT_BYTES = 256 * 1024 * 1024
MAX_BOM_BYTES = 4 * 1024 * 1024
MAX_ZIP_READ = 8 * 1024 * 1024
VERSIONS = ("1.2", "1.3", "1.4", "1.5", "1.6", "1.7")


class _ZipReader(io.BufferedReader):
    """Limit eager reads of the ZIP central directory before zipfile allocates it."""

    def read(self, size=-1):
        if size < 0:
            return read_bytes(super(), MAX_ZIP_READ)
        if size > MAX_ZIP_READ:
            raise ValueError("ZIP metadata exceeds the read limit")
        return super().read(size)


def _declarations(document):
    if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX":
        raise ValueError("expected a CycloneDX document")
    spec = document.get("specVersion")
    if spec not in VERSIONS:
        raise ValueError("unsupported specification version")
    revision = document.get("version", None if spec in VERSIONS[:3] else 1)
    if type(revision) is not int or revision < 1:
        raise ValueError("invalid BOM version")

    groups = [document.get("components", [])]
    count = 0
    while groups:
        group = groups.pop()
        if not isinstance(group, list):
            raise ValueError("invalid component list")
        for component in group:
            if not isinstance(component, dict) or not all(
                isinstance(component.get(key), str) and component[key] for key in ("type", "name")
            ):
                raise ValueError("invalid component")
            if ("version" in component or spec in VERSIONS[:2]) and not isinstance(
                component.get("version"), str
            ):
                raise ValueError("invalid component version")
            if "components" in component:
                groups.append(component["components"])
            count += 1

    dependencies = None
    if "dependencies" in document:
        dependencies = document["dependencies"]
        if not isinstance(dependencies, list):
            raise ValueError("invalid dependency list")
        for dependency in dependencies:
            if not isinstance(dependency, dict) or not isinstance(dependency.get("ref"), str):
                raise ValueError("invalid dependency reference")
            for key in ("dependsOn", "provides"):
                refs = dependency.get(key, [])
                if not isinstance(refs, list) or not all(isinstance(ref, str) for ref in refs):
                    raise ValueError("invalid dependency references")

    return {
        "spec_version": spec,
        "declared_components": count,
        "dependency_records": None if dependencies is None else len(dependencies),
    }


def _bom_bytes(package, reader, info):
    # ZipFile.open checks the local filename, encryption, and overlapping
    # entries. ZipExtFile then clips decoded output to the *declared* size,
    # which can make a malformed payload appear to be a valid JSON prefix.
    # Read this one bounded payload through to the end of its compression stream.
    with package.open(info):
        reader.seek(info.header_offset + 6)
        flags, method, crc, packed, size, name_length, extra_length = struct.unpack(
            "<HH4xIIIHH", reader.read(24)
        )
        if flags != info.flag_bits or method != info.compress_type:
            raise ValueError("conflicting ZIP member headers")
        # Streamed ZIPs provide sizes and CRC in a data descriptor. ZIP64
        # can store sizes in the extra field instead of the local header.
        if not flags & 0x08 and (
            crc != info.CRC
            or packed not in (info.compress_size, 0xffffffff)
            or size not in (info.file_size, 0xffffffff)
        ):
            raise ValueError("conflicting ZIP member size or CRC")
        reader.seek(info.header_offset + 30 + name_length + extra_length)
        raw = reader.read(info.compress_size)
    if len(raw) != info.compress_size:
        raise ValueError("truncated ZIP member")
    if info.compress_type == zipfile.ZIP_DEFLATED:
        inflater = zlib.decompressobj(-zlib.MAX_WBITS)
        raw = inflater.decompress(raw, MAX_BOM_BYTES + 1)
        if not inflater.eof or inflater.unused_data:
            raise ValueError("incomplete or trailing BOM data")
    if len(raw) != info.file_size or zlib.crc32(raw) != info.CRC:
        raise ValueError("BOM size or CRC mismatch")
    return raw


def _inspect_zip(staged):
    try:
        with _ZipReader(staged) as reader, zipfile.ZipFile(reader) as package:
            matches = [info for info in package.infolist() if info.filename == "bom.json"]
            if not matches:
                return {"status": "missing"}
            if len(matches) != 1:
                raise ValueError("ambiguous BOM")
            info = matches[0]
            if (
                info.orig_filename != "bom.json"
                or info.header_offset < 0
                or info.file_size > MAX_BOM_BYTES
                or info.compress_size > MAX_ZIP_READ
                or info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                or (info.compress_type == zipfile.ZIP_STORED and info.compress_size != info.file_size)
                or info.external_attr & 0x10
                or (
                    info.create_system == 3
                    and stat.S_IFMT(info.external_attr >> 16) not in (0, stat.S_IFREG)
                )
            ):
                raise ValueError("unsupported BOM entry")
            raw = _bom_bytes(package, reader, info)
            fields = _declarations(decode_json(raw, allow_bom=True, allow_lone_surrogates=True))
            return {"status": "present", "bom_sha256": hashlib.sha256(raw).hexdigest(), **fields}
    except (EOFError, ValueError, RuntimeError, struct.error, zipfile.BadZipFile, zlib.error):
        return {"status": "invalid"}


def inspect_artifact(source, size, path, kind):
    """Hash the TAR member once and inspect its ZIP without extracting any names."""
    if size > MAX_ARTIFACT_BYTES:
        digest = hashlib.file_digest(source, "sha256")
        fields = {"status": "invalid"}
    else:
        digest = hashlib.sha256()
        # A seekable temporary file avoids rereading the compressed TAR for
        # each ZIP lookup or holding an entire add-on in memory.
        with tempfile.TemporaryFile() as staged:
            for chunk in iter(lambda: source.read(256 * 1024), b""):
                digest.update(chunk)
                staged.write(chunk)
            staged.seek(0)
            fields = _inspect_zip(staged)
    return {"path": path, "kind": kind, "artifact_sha256": digest.hexdigest(), **fields}
