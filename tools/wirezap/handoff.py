"""Reserve an approved finding draft and record its manually observed tracker ticket."""

import hashlib
import io
from pathlib import Path
import re
import sys

from .arguments import ReportArgumentParser
from .assessment import MAX_INPUT_BYTES
from .draft import draft_from_record
from .har import MAX_HAR_BYTES
from .json_input import decode_json
from .output import json_text, new_output, sync_directory, write_stdout
from .report import validate_selector
from .review import read_regular_file
from .sharing import write_recipient_zip


class HandoffConflict(ValueError):
    """A different reservation or ticket already occupies this handoff."""


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _encode(document):
    return (json_text(document) + "\n").encode("ascii")


def _publish_once(path, data):
    try:
        with new_output(path) as stream:
            stream.write(data)
    except FileExistsError:
        previous = read_regular_file(path, 64 * 1024, numbered=True)
        if previous != data:
            raise HandoffConflict
        # The first writer may have stopped before it made the new name durable.
        sync_directory(path.parent)
        return False
    return True


def _prepare(args, reservation):
    raw = read_regular_file(args.assessment, MAX_INPUT_BYTES)
    har = read_regular_file(args.har, MAX_HAR_BYTES) if args.har is not None else None
    draft, _ = draft_from_record(decode_json(raw), args.finding, har=har, redacted=True)
    content = (draft + "\n").encode("utf-8")
    expected = io.BytesIO()
    write_recipient_zip(expected, "finding", content)
    approved = read_regular_file(args.approved_zip, 64 * 1024)
    if approved != expected.getvalue():
        raise ValueError("Recipient archive differs from the selected draft")
    payload = _encode({
        "schema_version": 1,
        "finding_id": args.finding,
        "destination": args.destination,
        "assessment_sha256": _digest(raw),
        "har_sha256": _digest(har) if har is not None else None,
        "draft_sha256": _digest(content),
        "archive_sha256": _digest(approved),
    })
    return payload, _publish_once(reservation, payload)


def _read_reservation(path, destination, finding):
    payload = read_regular_file(path, 64 * 1024, numbered=True)
    row = decode_json(payload)
    fields = {"schema_version", "destination", "finding_id", "assessment_sha256",
              "har_sha256", "draft_sha256", "archive_sha256"}
    if (not isinstance(row, dict) or row.keys() != fields
            or type(row["schema_version"]) is not int or row["schema_version"] != 1
            or row["destination"] != destination or row["finding_id"] != finding):
        raise ValueError("Invalid reservation")
    for field in ("assessment_sha256", "draft_sha256", "archive_sha256", "har_sha256"):
        value = row[field]
        if field == "har_sha256" and value is None:
            continue
        if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value):
            raise ValueError("Invalid reservation digest")
    return payload


def handoff(args):
    validate_selector(args.destination, "destination")
    if not re.fullmatch("wz1-[0-9a-f]{64}", args.finding):
        raise ValueError("Invalid finding reference")
    # Hash both selectors so case-insensitive filesystems also separate their histories.
    identity = _digest(_encode([args.destination, args.finding]))
    reservation = args.directory / f"wzh1-{identity}.prepared.json"
    receipt = args.directory / f"wzh1-{identity}.ticket.json"
    created = False
    if args.action == "prepare":
        payload, created = _prepare(args, reservation)
    else:
        payload = _read_reservation(reservation, args.destination, args.finding)

    reservation_hash = _digest(payload)
    if args.action == "record":
        validate_selector(args.ticket, "ticket")
        _publish_once(receipt, _encode({"reservation_sha256": reservation_hash, "ticket": args.ticket}))
        return {"status": "recorded", "ticket": args.ticket}
    try:
        ticket = decode_json(read_regular_file(receipt, 64 * 1024, numbered=True))
    except FileNotFoundError:
        return {"status": "prepared" if created else "pending", "ticket": None}
    if (not isinstance(ticket, dict) or ticket.keys() != {"reservation_sha256", "ticket"}
            or ticket["reservation_sha256"] != reservation_hash):
        raise ValueError("Invalid receipt")
    return {"status": "recorded", "ticket": validate_selector(ticket["ticket"], "ticket")}


def main(argv=None):
    parser = ReportArgumentParser("tools.wirezap.handoff", description=__doc__)
    parser.add_argument("action", choices=("prepare", "status", "record"))
    parser.add_argument("assessment", nargs="?", type=Path, help="assessment JSON for prepare")
    parser.add_argument("--directory", required=True, type=Path, help="existing private ledger directory")
    parser.add_argument("--finding", required=True, help="full stable finding ID")
    parser.add_argument("--destination", required=True, help="private tracker alias, e.g. issue-board")
    parser.add_argument("--har", type=Path, help="referenced private HAR for prepare")
    parser.add_argument("--approved-zip", type=Path, help="recipient ZIP you reviewed for prepare")
    parser.add_argument("--ticket", help="manually observed ticket ID for record")
    args = parser.parse_args(argv)
    if args.action == "prepare":
        if args.assessment is None or args.approved_zip is None or args.ticket is not None:
            parser.usage_error("prepare requires an assessment and --approved-zip, and excludes --ticket.")
    elif args.assessment is not None or args.approved_zip is not None or args.har is not None:
        parser.usage_error("Only prepare accepts assessment evidence or --approved-zip.")
    elif (args.action == "record") != (args.ticket is not None):
        parser.usage_error("Only record requires and accepts --ticket.")
    try:
        result = handoff(args)
    except HandoffConflict:
        print("A different handoff already exists. Check its local status and the tracker.", file=sys.stderr)
        return 2
    except (OSError, ValueError, RecursionError, OverflowError):
        print("Could not complete the handoff. Check the local inputs and private directory.", file=sys.stderr)
        return 1
    return 0 if write_stdout(json_text(result)) else 1


if __name__ == "__main__":
    raise SystemExit(main())
