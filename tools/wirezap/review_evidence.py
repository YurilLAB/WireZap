"""Check the availability of evidence for one saved analyst decision."""

import hashlib
from pathlib import Path
import sys

from .arguments import ReportArgumentParser
from .assessment import MAX_INPUT_BYTES
from .har import MAX_HAR_BYTES
from .output import json_text, write_stdout
from .review import HISTORY_INTACT, history_status, read_regular_file, read_review_entry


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
        entry, raw = read_review_entry(args.review)
        history = history_status(args.review, entry)
        digest = hashlib.sha256(raw).hexdigest()
        evidence = {
            "assessment": evidence_status(args.record, entry["assessment_sha256"], MAX_INPUT_BYTES),
            "har": evidence_status(args.har, entry.get("har_sha256"), MAX_HAR_BYTES),
        }
    except (OSError, ValueError, RecursionError, OverflowError):
        print("Could not check evidence. Check the numbered review and supplied inputs.", file=sys.stderr)
        return 1
    result = {"schema_version": 1, "revision": entry["revision"], "decision": entry["decision"],
              "evidence": evidence, "history": history, "review_sha256": digest}
    if not write_stdout(json_text(result)):
        return 1
    intact = history in HISTORY_INTACT
    return 0 if intact and all(value in ("matches", "not_recorded") for value in evidence.values()) else 3


if __name__ == "__main__":
    raise SystemExit(main())
