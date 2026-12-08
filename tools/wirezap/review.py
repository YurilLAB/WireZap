"""Append a private analyst decision to the revision history of one finding."""

import hashlib
import os
from pathlib import Path
import re
import stat
import sys

from .arguments import ReportArgumentParser
from .assessment import MAX_INPUT_BYTES, read_har, report_from_record
from .json_input import decode_json, read_bytes, reject_lone_surrogates
from .output import json_text, new_output, sync_directory, write_stdout
from .report import validate_selector


class RevisionConflict(ValueError):
    pass


EDIT_FIELDS = ("author", "decision", "reason", "expected_revision")


def validate_edit(edit):
    if not isinstance(edit, dict) or set(edit) != set(EDIT_FIELDS):
        raise ValueError("Invalid review fields")
    validate_selector(edit["author"], "author")
    if edit["decision"] not in ("confirmed", "dismissed", "needs_review"):
        raise ValueError("Invalid decision")
    reason = edit["reason"]
    if not isinstance(reason, str) or not reason.strip() or len(reason) > 4096:
        raise ValueError("Invalid reason")
    previous = edit["expected_revision"]
    if type(previous) is not int or not 0 <= previous < 1_000_000_000:
        raise ValueError("Invalid revision")


def read_regular_file(path, limit, *, numbered=False):
    # A named pipe without a writer would otherwise block before fstat.
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    if numbered:
        expected = path.lstat()
        if not stat.S_ISREG(expected.st_mode):
            raise OSError("Expected a regular numbered revision")
        flags |= getattr(os, "O_NOFOLLOW", 0)
    with open(path, "rb", opener=lambda name, _: os.open(name, flags)) as stream:
        actual = os.fstat(stream.fileno())
        if not stat.S_ISREG(actual.st_mode) or (numbered and not os.path.samestat(expected, actual)):
            raise OSError("Expected a regular file")
        return read_bytes(stream, limit)


def read_review(path):
    # Versions before December 2026 stored an escaped lone surrogate from a decision's reason.
    entry = decode_json(read_regular_file(path, 64 * 1024, numbered=True), allow_lone_surrogates=True)
    required = {"schema_version", "revision", "project_id", "assessment_id", "finding_id",
                "assessment_sha256", *EDIT_FIELDS}
    if not isinstance(entry, dict) or set(entry) not in (required, required | {"har_sha256"}):
        raise ValueError("Invalid review fields")
    if type(entry["schema_version"]) is not int or entry["schema_version"] != 1:
        raise ValueError("Unsupported review schema")
    validate_edit({key: entry[key] for key in EDIT_FIELDS})
    validate_selector(entry["project_id"], "project_id")
    for key, prefix in (("finding_id", "wz1-"), ("assessment_id", "wza1-"),
                        ("assessment_sha256", ""), ("har_sha256", "")):
        if key in entry and (not isinstance(entry[key], str)
                             or not re.fullmatch(prefix + "[0-9a-f]{64}", entry[key])):
            raise ValueError("Invalid review reference")
    revision = entry["revision"]
    if type(revision) is not int or revision != entry["expected_revision"] + 1:
        raise ValueError("Invalid review revision")
    if path.name != f"{entry['finding_id']}.{revision}.json":
        raise ValueError("Review differs from its numbered filename")
    return entry


def append_review(directory, raw, finding_id, edit, har=None):
    record = decode_json(raw)
    report = report_from_record(record, har=har)
    if not any(row["finding_id"] == finding_id for row in report["findings"]):
        raise ValueError("Unknown finding")
    validate_edit(edit)
    reject_lone_surrogates(edit)
    # A mistyped or missing history directory is an input error, not a competing edit.
    if not stat.S_ISDIR(directory.stat().st_mode):
        raise NotADirectoryError("Review history must be a directory")
    previous = edit["expected_revision"]
    if previous:
        path = directory / f"{finding_id}.{previous}.json"
        try:
            predecessor = read_review(path)
        except FileNotFoundError:
            raise RevisionConflict() from None
        if predecessor["project_id"] != record["project_id"]:
            raise ValueError("Review history belongs to a different project")
    revision = previous + 1
    entry = {"schema_version": 1, "revision": revision, "project_id": record["project_id"],
             "assessment_id": report["assessment_id"], "finding_id": finding_id,
             "assessment_sha256": hashlib.sha256(raw).hexdigest(), **edit}
    if har is not None:
        entry["har_sha256"] = hashlib.sha256(har).hexdigest()
    payload = (json_text(entry) + "\n").encode("ascii")
    destination = directory / f"{finding_id}.{revision}.json"
    try:
        with new_output(destination) as stream:
            stream.write(payload)
    except FileExistsError:
        try:
            existing = read_regular_file(destination, len(payload), numbered=True)
        except ValueError:
            raise RevisionConflict() from None
        if existing != payload:
            raise RevisionConflict() from None
        # The first writer may have stopped before it made the new name durable.
        sync_directory(directory)
    return revision


def main(argv=None):
    parser = ReportArgumentParser("tools.wirezap.review", description=__doc__)
    parser.add_argument("record", type=Path)
    parser.add_argument("--directory", required=True, type=Path)
    parser.add_argument("--finding", required=True)
    parser.add_argument("--har", type=Path)
    args = parser.parse_args(argv)
    try:
        with args.record.open("rb") as stream:
            raw = read_bytes(stream, MAX_INPUT_BYTES)
        edit = decode_json(read_bytes(sys.stdin.buffer, 64 * 1024))
        revision = append_review(args.directory, raw, args.finding, edit,
                                 read_har(args.har) if args.har is not None else None)
    except RevisionConflict:
        print("Revision conflict. Read the current review before submitting another decision.", file=sys.stderr)
        return 2
    except (OSError, ValueError, RecursionError, OverflowError):
        print("Could not record the review. Check the private inputs and directory.", file=sys.stderr)
        return 1
    return 0 if write_stdout(f"Recorded revision {revision}.") else 1


if __name__ == "__main__":
    raise SystemExit(main())
