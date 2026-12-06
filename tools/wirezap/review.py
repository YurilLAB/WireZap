"""Append a private analyst decision to the revision history of one finding."""

import hashlib
from pathlib import Path
import sys

from .arguments import ReportArgumentParser
from .assessment import MAX_INPUT_BYTES, read_har, report_from_record
from .json_input import decode_json, read_bytes
from .output import json_text, new_output, write_stdout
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


def append_review(directory, raw, finding_id, edit, har=None):
    record = decode_json(raw)
    report = report_from_record(record, har=har)
    if not any(row["finding_id"] == finding_id for row in report["findings"]):
        raise ValueError("Unknown finding")
    validate_edit(edit)
    previous = edit["expected_revision"]
    if previous and not (directory / f"{finding_id}.{previous}.json").is_file():
        raise RevisionConflict()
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
        with destination.open("rb") as stream:
            if stream.read(len(payload) + 1) != payload:
                raise RevisionConflict() from None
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
