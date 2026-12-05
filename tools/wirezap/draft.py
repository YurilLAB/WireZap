"""Prepare a local issue draft for one finding in a recorded assessment."""

from pathlib import Path
import sys

from .output import write_stdout
from .arguments import ReportArgumentParser
from .assessment import read_har, read_input, read_record, report_from_record
from .output import write_stdout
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
        f"({coverage['reached']}/{coverage['expected']} expected routes reached).",
        "",
        outcome,
        next_action,
    ))
    limited = coverage["status"] == "incomplete" or finding["verification"] == "inconclusive"
    return draft, limited


def main(argv=None):
    parser = ReportArgumentParser("tools.wirezap.draft", description=__doc__)
    parser.add_argument(
        "record", nargs="?", type=Path, help="private assessment JSON, defaults to stdin"
    )
    parser.add_argument(
        "--finding", required=True, metavar="ID", help="full finding ID from the local team report"
    )
    parser.add_argument("--har", type=Path, help="private HAR when required by the record")
    add_share_option(parser)
    args = parser.parse_args(argv)
    try:
        record = read_input(sys.stdin.buffer) if args.record is None else read_record(args.record)
        har = read_har(args.har) if args.har is not None else None
        draft, limited = draft_from_record(
            record, args.finding, har=har, redacted=args.share_to is not None
        )
    except (OSError, ValueError, RecursionError, OverflowError):
        print(
            "Could not prepare draft. Check the assessment, HAR and full finding ID.",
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
