"""Check the availability of evidence for one saved analyst decision."""

import hashlib
import os
from pathlib import Path
import re
import stat
import sys

from .arguments import ReportArgumentParser
from .assessment import MAX_INPUT_BYTES
from .har import MAX_HAR_BYTES
from .json_input import decode_json, read_bytes
from .output import json_text, write_stdout
from .report import validate_selector
from .review import EDIT_FIELDS, validate_edit


def read_regular_file(path, limit):
    # A named pipe without a writer would otherwise block before fstat.
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with open(path, "rb", opener=lambda name, _: os.open(name, flags)) as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise OSError("Expected a regular file")
        return read_bytes(stream, limit)


def read_review(path):
    entry = decode_json(read_regular_file(path, 64 * 1024))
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


def evidence_status(path, expected, limit):
    if expected is None:
        if path is not None:
            raise ValueError("No capture was recorded for this revision")
        return "not_recorded"
    if path is None:
        return "not_supplied"
    try:
        data = read_regular_file(path, limit)
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "unreadable"
    except ValueError:
        # An accepted evidence file could not have exceeded its input limit.
        return "changed"
    return "matches" if hashlib.sha256(data).hexdigest() == expected else "changed"


def main(argv=None):
    parser = ReportArgumentParser("tools.wirezap.review_evidence", description=__doc__)
    parser.add_argument("review", type=Path, help="numbered revision in a trusted private directory")
    parser.add_argument("--record", type=Path, help="original private assessment JSON")
    parser.add_argument("--har", type=Path, help="original private HTTP capture, if recorded")
    args = parser.parse_args(argv)
    try:
        entry = read_review(args.review)
        evidence = {
            "assessment": evidence_status(args.record, entry["assessment_sha256"], MAX_INPUT_BYTES),
            "har": evidence_status(args.har, entry.get("har_sha256"), MAX_HAR_BYTES),
        }
    except (OSError, ValueError, RecursionError, OverflowError):
        print("Could not check evidence. Check the numbered review and supplied inputs.", file=sys.stderr)
        return 1
    result = {"schema_version": 1, "revision": entry["revision"],
              "decision": entry["decision"], "evidence": evidence}
    if not write_stdout(json_text(result)):
        return 1
    return 0 if all(value in ("matches", "not_recorded") for value in evidence.values()) else 3


if __name__ == "__main__":
    raise SystemExit(main())
