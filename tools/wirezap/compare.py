"""Compare two recorded WireZap assessments and write a shareable summary."""

import argparse
import json
from pathlib import Path
import sys

from .assessment import read_har, read_record
from .comparison import compare_assessments


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path, help="private baseline assessment JSON")
    parser.add_argument("after", type=Path, help="private follow-up assessment JSON")
    parser.add_argument("--before-har", type=Path, help="baseline HAR when required by the record")
    parser.add_argument("--after-har", type=Path, help="follow-up HAR when required by the record")
    parser.add_argument(
        "--require-context", action="store_true",
        help="flag missing environment, role, and rule policy declarations even on legacy runs",
    )
    args = parser.parse_args(argv)
    try:
        result = compare_assessments(
            read_record(args.before), read_record(args.after),
            before_har=read_har(args.before_har) if args.before_har is not None else None,
            after_har=read_har(args.after_har) if args.after_har is not None else None,
            require_context=args.require_context,
        )
    except (OSError, ValueError, RecursionError, OverflowError):
        print("Invalid WireZap comparison input.", file=sys.stderr)
        return 1

    print(json.dumps(result, ensure_ascii=True, allow_nan=False, indent=2, sort_keys=True))
    return 3 if result["comparison_limits"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
