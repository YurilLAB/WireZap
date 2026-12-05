"""Review an assessment locally or export a redacted recipient archive."""

from pathlib import Path
import sys

from .arguments import ReportArgumentParser
from .assessment import assessment_reports, read_har, read_input, read_record
from .assessment import report_from_record as report_from_record
from .output import json_text, new_output, write_stdout
from .sharing import add_share_option, assessment_document, json_document, publish_share


def write_private_diagnostics(destination, diagnostics):
    with new_output(destination) as file:
        file.write((json_text(diagnostics) + "\n").encode("utf-8"))


def main(argv=None):
    parser = ReportArgumentParser("tools.wirezap", description=__doc__)
    parser.add_argument("record", nargs="?", type=Path, help="assessment JSON; defaults to stdin")
    parser.add_argument("--har", type=Path, help="private HAR 1.2 export for route coverage")
    parser.add_argument(
        "--route-diagnostics", type=Path, metavar="FILE",
        help="write private HAR diagnostics to a new file",
    )
    add_share_option(parser)
    args = parser.parse_args(argv)
    if args.share_to is not None and args.route_diagnostics is not None:
        parser.usage_error("run --share-to and --route-diagnostics separately")
    if args.route_diagnostics is not None and args.har is None:
        parser.usage_error("--route-diagnostics requires --har")
    try:
        record = read_input(sys.stdin.buffer) if args.record is None else read_record(args.record)
        har = read_har(args.har) if args.har is not None else None
        result, diagnostics = assessment_reports(record, har=har)
        if args.share_to is not None:
            document = assessment_document(result)
    except (OSError, ValueError, RecursionError, OverflowError):
        print("Invalid WireZap assessment record.", file=sys.stderr)
        return 1
    if args.route_diagnostics is not None:
        try:
            write_private_diagnostics(args.route_diagnostics, diagnostics)
        except OSError:
            print("Could not write private route diagnostics.", file=sys.stderr)
            return 1

    if args.share_to is None:
        if not write_stdout(json_text(result)):
            return 1
    elif not publish_share(args.share_to, "assessment", json_document(document)):
        return 1
    if result["coverage"]["status"] != "complete":
        return 3
    if any(row["verification"] == "inconclusive" for row in result["findings"]):
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
