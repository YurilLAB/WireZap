"""Prepare a local issue draft for one finding in a recorded assessment."""

import hashlib
from pathlib import Path
import sys

from .arguments import ReportArgumentParser
from .assessment import MAX_INPUT_BYTES, read_har, report_from_record
from .json_input import decode_json, read_bytes
from .output import write_stdout
from .review import HISTORY_INTACT, history_status, read_review_entry
from .sharing import add_share_option, publish_share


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


def draft_from_record(record, finding_id: str, *, har=None, redacted=False) -> tuple[str, bool]:
    """Return the draft and whether the selected evidence or run coverage is limited."""
    report = report_from_record(record, har=har)
    return _draft_from_report(report, finding_id, redacted=redacted)


def _draft_from_report(report, finding_id, *, redacted):
    finding = next((row for row in report["findings"] if row["finding_id"] == finding_id), None)
    if finding is None:
        raise ValueError("Finding absent from the assessment")

    coverage = report["coverage"]
    outcome, next_action = _OUTCOMES[finding["verification"]]
    if redacted:
        heading = [f"Review finding for rule {finding['rule_id']}", ""]
    else:
        short_id = finding["finding_id"].removeprefix("wz1-")[:12]
        heading = [
            f"Review WireZap finding {short_id} for rule {finding['rule_id']}", "",
            f"Finding ID {finding['finding_id']}", f"Assessment ID {report['assessment_id']}",
        ]
    draft = "\n".join((
        *heading,
        f"Reported severity is {finding['severity']}.",
        f"Assessment coverage is {coverage['status']} "
        f"({coverage['reached']}/{coverage['expected']} expected routes reached{_copies(coverage)}).",
        "",
        outcome,
        next_action,
    ))
    limited = coverage["status"] == "incomplete" or finding["verification"] == "inconclusive"
    return draft, limited


def _copies(coverage):
    copies = coverage.get("reached_from_copies")
    if not copies:
        return ""
    return f", {copies} of them only from {'a reused or cached copy' if copies == 1 else 'reused or cached copies'}"


def main(argv=None):
    parser = ReportArgumentParser("tools.wirezap.draft", description=__doc__)
    parser.add_argument(
        "record", nargs="?", type=Path, help="private assessment JSON, defaults to stdin"
    )
    parser.add_argument(
        "--finding", required=True, metavar="ID", help="full finding ID from the local team report"
    )
    parser.add_argument("--har", type=Path, help="private HAR when required by the record")
    parser.add_argument("--review", type=Path, help="include the decision from a matching numbered review")
    add_share_option(parser)
    args = parser.parse_args(argv)
    if args.review is not None and args.share_to is not None:
        parser.usage_error("--review is for a team draft and cannot be combined with --share-to.")
    try:
        if args.record is None:
            raw = read_bytes(sys.stdin.buffer, MAX_INPUT_BYTES)
        else:
            with args.record.open("rb") as stream:
                raw = read_bytes(stream, MAX_INPUT_BYTES)
        record = decode_json(raw)
        har = read_har(args.har) if args.har is not None else None
        report = report_from_record(record, har=har)
        draft, limited = _draft_from_report(report, args.finding, redacted=args.share_to is not None)
        if args.review is not None:
            review, review_raw = read_review_entry(args.review)
            anchor = hashlib.sha256(review_raw).hexdigest()
            expected = {
                "project_id": record["project_id"],
                "assessment_id": report["assessment_id"],
                "finding_id": args.finding,
                "assessment_sha256": hashlib.sha256(raw).hexdigest(),
                "har_sha256": hashlib.sha256(har).hexdigest() if har is not None else None,
            }
            if any(review.get(key) != value for key, value in expected.items()):
                print("The selected review does not match this finding and its evidence.", file=sys.stderr)
                return 1
            if history_status(args.review, review) not in HISTORY_INTACT:
                print("An earlier entry in the selected review's history has changed or is missing.",
                      file=sys.stderr)
                return 1
            # The digest lets a teammate check later that this entry and its links are unchanged.
            draft += (f"\n\nAnalyst decision at revision {review['revision']}: {review['decision']}."
                      f" Review SHA-256: {anchor}.")
    except (OSError, ValueError, RecursionError, OverflowError):
        print(
            "Could not prepare draft. Check the assessment, HAR, finding ID and any selected review.",
            file=sys.stderr,
        )
        return 1
    if args.share_to is None:
        if not write_stdout(draft):
            return 1
    elif not publish_share(args.share_to, "finding", (draft + "\n").encode("utf-8")):
        return 1
    return 3 if limited else 0


if __name__ == "__main__":
    raise SystemExit(main())
