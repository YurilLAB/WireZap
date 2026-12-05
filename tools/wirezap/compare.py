"""Compare two WireZap assessments locally or export a redacted recipient archive."""

from pathlib import Path
import sys

from .arguments import ReportArgumentParser
from .assessment import read_har, read_record
from .comparison import compare_assessments
from .output import json_text, write_stdout
from .sharing import add_share_option, comparison_document, json_document, publish_share


def main(argv=None):
    parser = ReportArgumentParser("tools.wirezap.compare", description=__doc__)
    parser.add_argument("before", type=Path, help="private baseline assessment JSON")
    parser.add_argument("after", type=Path, help="private follow-up assessment JSON")
    parser.add_argument("--before-har", type=Path, help="baseline HAR when required by the record")
    parser.add_argument("--after-har", type=Path, help="follow-up HAR when required by the record")
    parser.add_argument(
        "--require-context", action="store_true",
        help="flag missing environment, role, and rule policy declarations even on legacy runs",
    )
    add_share_option(parser)
    args = parser.parse_args(argv)
    try:
        result = compare_assessments(
            read_record(args.before), read_record(args.after),
            before_har=read_har(args.before_har) if args.before_har is not None else None,
            after_har=read_har(args.after_har) if args.after_har is not None else None,
            require_context=args.require_context,
        )
        if args.share_to is not None:
            document = comparison_document(result)
    except (OSError, ValueError, RecursionError, OverflowError):
        print("Invalid WireZap comparison input.", file=sys.stderr)
        return 1

    if args.share_to is None:
        if not write_stdout(json_text(result)):
            return 1
    elif not publish_share(args.share_to, "comparison", json_document(document)):
        return 1
    return 3 if result["comparison_limits"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
