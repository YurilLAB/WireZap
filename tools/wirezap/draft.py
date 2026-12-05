"""Prepare a local issue draft for one finding in a recorded assessment."""

import argparse
from pathlib import Path
import sys

from .assessment import read_har, read_input, read_record, report_from_record


_OUTCOMES = {
    "reproduced": (
        "The recorded checks reproduced the finding.",
        "Review the supporting evidence and assign an owner if action is needed.",
    ),
    "did_not_reproduce": (
        "The recorded checks did not reproduce the finding in this assessment.",
        "Compare the earlier and current evidence before deciding whether to close the issue.",
    ),
    "inconclusive": (
        "The recorded checks were inconclusive.",
        "Review the verification prerequisites and recorded response before making a decision.",
    ),
}


def draft_from_record(record, finding_id: str, *, har=None) -> tuple[str, bool]:
    """Return the draft and whether the selected evidence or run coverage is limited."""
    report = report_from_record(record, har=har)
    finding = next((row for row in report["findings"] if row["finding_id"] == finding_id), None)
    if finding is None:
        raise ValueError("Finding absent from the assessment")

    coverage = report["coverage"]
    outcome, next_action = _OUTCOMES[finding["verification"]]
    short_id = finding["finding_id"].removeprefix("wz1-")[:12]
    draft = "\n".join((
        f"Review WireZap finding {short_id} for rule {finding['rule_id']}",
        "",
        f"Finding ID {finding['finding_id']}",
        f"Assessment ID {report['assessment_id']}",
        f"Reported severity is {finding['severity']}.",
        f"Assessment coverage is {coverage['status']} "
        f"({coverage['reached']}/{coverage['expected']} expected routes reached).",
        "",
        outcome,
        next_action,
    ))
    limited = coverage["status"] == "incomplete" or finding["verification"] == "inconclusive"
    return draft, limited


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument(
        "record", nargs="?", type=Path, help="private assessment JSON, defaults to stdin"
    )
    parser.add_argument(
        "--finding", required=True, metavar="ID", help="full finding ID from the shareable report"
    )
    parser.add_argument("--har", type=Path, help="private HAR when required by the record")
    args, unknown = parser.parse_known_args(argv)
    if unknown:
        # A mistyped option can contain a private path or selector.
        parser.error("unexpected arguments")
    try:
        record = read_input(sys.stdin.buffer) if args.record is None else read_record(args.record)
        har = read_har(args.har) if args.har is not None else None
        draft, limited = draft_from_record(record, args.finding, har=har)
    except (OSError, ValueError, RecursionError, OverflowError):
        print(
            "Could not prepare draft. Check the assessment, HAR and full finding ID.",
            file=sys.stderr,
        )
        return 1
    print(draft)
    return 3 if limited else 0


if __name__ == "__main__":
    raise SystemExit(main())
