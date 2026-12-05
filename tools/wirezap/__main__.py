"""Turn recorded WireZap assessment evidence into a shareable JSON summary."""

import argparse
import json
import os
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile

from .assessment import assessment_reports, read_har, read_input, read_record
from .assessment import report_from_record as report_from_record


def _json_output(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, indent=2, sort_keys=True)


def write_private_diagnostics(destination, diagnostics):
    # Publish the complete file without replacing an existing name.
    file = NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=destination.parent,
        prefix=".wirezap-diagnostics-", delete=False,
    )
    temporary = Path(file.name)
    try:
        with file:
            if os.name == "posix" and os.fstat(file.fileno()).st_mode & 0o077:
                raise PermissionError("Route diagnostics require a private output file")
            file.write(_json_output(diagnostics) + "\n")
        os.link(temporary, destination)
    finally:
        temporary.unlink()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("record", nargs="?", type=Path, help="assessment JSON; defaults to stdin")
    parser.add_argument("--har", type=Path, help="private HAR 1.2 export for route coverage")
    parser.add_argument(
        "--route-diagnostics", type=Path, metavar="FILE",
        help="write private HAR diagnostics to a new file",
    )
    args = parser.parse_args(argv)
    if args.route_diagnostics is not None and args.har is None:
        parser.error("--route-diagnostics requires --har")
    try:
        record = read_input(sys.stdin.buffer) if args.record is None else read_record(args.record)
        har = read_har(args.har) if args.har is not None else None
        result, diagnostics = assessment_reports(record, har=har)
    except (OSError, ValueError, RecursionError, OverflowError):
        print("Invalid WireZap assessment record.", file=sys.stderr)
        return 1
    if args.route_diagnostics is not None:
        try:
            write_private_diagnostics(args.route_diagnostics, diagnostics)
        except OSError:
            print("Could not write private route diagnostics.", file=sys.stderr)
            return 1

    print(_json_output(result))
    if result["coverage"]["status"] != "complete":
        return 3
    if any(row["verification"] == "inconclusive" for row in result["findings"]):
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
