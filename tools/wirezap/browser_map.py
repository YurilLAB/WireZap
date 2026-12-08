"""Review recorded browser states against a private, predeclared inventory."""

import hashlib
from pathlib import Path
import sys

from .arguments import ReportArgumentParser
from .json_input import decode_json, read_bytes
from .output import json_text, write_private_diagnostics, write_stdout
from .report import validate_selector
from .sharing import add_share_option, json_document, publish_share


MAX_BYTES = 8 * 1024 * 1024
MAX_STATES = 10_000
MAX_EVENTS = 50_000
_STOP_REASONS = {"exhausted", "time_limit", "cancelled", "observer_lost", "error"}


def _identifier(row, key):
    return validate_selector(row.get(key), key)


def _flag(row, key):
    value = row.get(key)
    if type(value) is not bool:
        raise ValueError("Invalid browser observation flag")
    return value


def _record(raw):
    if len(raw) > MAX_BYTES:
        raise ValueError("Browser input exceeds the size limit")
    # A recorder can copy an unpaired surrogate from page text; identifiers are checked separately.
    record = decode_json(raw, allow_lone_surrogates=True)
    if (
        type(record) is not dict or type(record.get("schema_version")) is not int
        or record["schema_version"] != 1
    ):
        raise ValueError("Unsupported browser input schema")
    return record


def _rows(record, key, maximum):
    rows = record.get(key)
    if type(rows) is not list or len(rows) > maximum or any(type(row) is not dict for row in rows):
        raise ValueError("Invalid browser input rows")
    return rows


def _event(row):
    """Normalize relevant fields before checking duplicates or applying an observation."""
    tab = _identifier(row, "tab_id")
    kind = row.get("kind")
    if kind == "identity":
        fields = (_identifier(row, "role_id"), _flag(row, "verified"))
    elif kind in ("reference", "response"):
        fields = (_identifier(row, "location_id"), _flag(row, "in_scope"))
        if kind == "response":
            status = row.get("status")
            if type(status) is not int or not 100 <= status <= 599:
                raise ValueError("Invalid recorded HTTP status")
            fields += (status,)
    elif kind == "navigation":
        fields = (
            _identifier(row, "navigation_id"), _identifier(row, "location_id"), _flag(row, "in_scope")
        )
    elif kind == "visible":
        fields = (
            _identifier(row, "navigation_id"), _identifier(row, "location_id"),
            _identifier(row, "condition_id"), _flag(row, "document_visible"),
            _flag(row, "element_visible"), _flag(row, "in_viewport"),
            _identifier(row, "role_id"), _flag(row, "identity_verified"),
        )
    else:
        raise ValueError("Unknown browser event")
    return tab, kind, fields


def summarize(inventory_raw, capture_raw):
    """Consume recorder assertions without loading any URL, selector or browser."""
    report, _ = evaluate_browser_map(inventory_raw, capture_raw, include_diagnostics=False)
    return report


def evaluate_browser_map(inventory_raw, capture_raw, *, include_diagnostics=False):
    """Return public counts and, when requested, a private row for each declared state."""
    inventory = _record(inventory_raw)
    capture = _record(capture_raw)
    if capture.get("inventory_sha256") != hashlib.sha256(inventory_raw).hexdigest():
        raise ValueError("Browser inventory digest mismatch")
    for key in ("run_id", "context_id"):
        if _identifier(inventory, key) != _identifier(capture, key):
            raise ValueError("Browser capture context mismatch")
    tab, role = _identifier(inventory, "tab_id"), _identifier(inventory, "role_id")
    states = _rows(inventory, "states", MAX_STATES)
    expected = {(_identifier(row, "location_id"), _identifier(row, "condition_id")) for row in states}
    if len(expected) != len(states):
        raise ValueError("Duplicate expected browser state")
    locations = {location for location, _ in expected}
    events = _rows(capture, "events", MAX_EVENTS)
    count = capture.get("event_count")
    stop = capture.get("stop_reason")
    if (
        type(count) is not int or not 0 <= count <= MAX_EVENTS
        or type(stop) is not str or stop not in _STOP_REASONS
    ):
        raise ValueError("Invalid browser capture footer")

    referenced, responded = set(), set()
    location_visits = {}
    first_visible_on_visit = {}
    visibility_gaps = {}
    authorized = False
    current = None
    used_navigations = set()
    seen = {}
    for row in events:
        seq = row.get("seq")
        if type(seq) is not int or not 1 <= seq <= count:
            raise ValueError("Invalid browser sequence")
        if any(row.get(key, capture[key]) != capture[key] for key in ("run_id", "context_id")):
            raise ValueError("Browser event context mismatch")
        observed = _event(row)
        if seq in seen:
            if seen[seq] != observed:
                raise ValueError("Conflicting browser events")
            continue
        if seq != len(seen) + 1:
            raise ValueError("Gap or reordering in browser capture")
        seen[seq] = observed
        event_tab, kind, fields = observed
        if event_tab != tab:
            continue
        if kind == "identity":
            # Reauthentication starts a new identity interval, even for the same role.
            authorized = fields == (role, True)
            current = None
        elif kind == "navigation":
            nav, location, in_scope = fields
            if nav in used_navigations:
                raise ValueError("Reused browser navigation identifier")
            used_navigations.add(nav)
            # An in-scope sign-in page can establish identity loss even outside the inventory.
            current = (nav, location) if authorized and in_scope else None
            if current is not None and location in locations:
                location_visits[location] = location_visits.get(location, 0) + 1
        elif kind == "visible":
            (nav, location, condition, document, element, viewport,
             observed_role, identity_verified) = fields
            if current != (nav, location):
                continue
            if not identity_verified or observed_role != role:
                authorized = False
                current = None
            elif (location, condition) in expected:
                state = (location, condition)
                if document and element and viewport:
                    first_visible_on_visit.setdefault(state, location_visits[location])
                elif include_diagnostics:
                    gaps = visibility_gaps.setdefault(state, set())
                    if not document:
                        gaps.add("document_hidden")
                    if not element:
                        gaps.add("element_hidden")
                    if not viewport:
                        gaps.add("outside_viewport")
        elif authorized and fields[1] and fields[0] in locations:
            # A response in this tab can be a prefetch or an error page.
            (referenced if kind == "reference" else responded).add(fields[0])
    if len(seen) != count:
        raise ValueError("Truncated browser capture")
    reasons = []
    if not expected:
        reasons.append("empty_inventory")
    if not authorized:
        reasons.append("final_identity_unverified")
    if stop != "exhausted":
        reasons.append(stop)
    visible = first_visible_on_visit.keys()
    if visible != expected:
        reasons.append("states_unverified")
    report = {
        "schema_version": 1, "report_type": "browser_states",
        "status": "incomplete" if reasons else "complete", "reasons": reasons,
        "states": {
            "expected": len(expected), "visible": len(visible), "unverified": len(expected) - len(visible),
        },
        "locations": {"expected": len(locations), "referenced": len(referenced),
                      "with_http_response": len(responded), "navigated": len(location_visits)},
    }
    diagnostics = None
    if include_diagnostics:
        rows = []
        for row in states:
            location, condition = row["location_id"], row["condition_id"]
            state = (location, condition)
            rows.append({
                "location_id": location, "condition_id": condition,
                "referenced": location in referenced, "with_http_response": location in responded,
                "navigated": location in location_visits, "visible": state in visible,
                "location_visits": location_visits.get(location, 0),
                "first_visible_on_visit": first_visible_on_visit.get(state),
                "visibility_gaps": [] if state in visible else sorted(visibility_gaps.get(state, ())),
            })
        diagnostics = {
            "schema_version": 1, "report_type": "browser_state_diagnostics",
            "inventory_sha256": capture["inventory_sha256"],
            "capture_sha256": hashlib.sha256(capture_raw).hexdigest(), "states": rows,
        }
    return report, diagnostics


def main(argv=None):
    parser = ReportArgumentParser("tools.wirezap.browser_map", description=__doc__)
    parser.add_argument("inventory", type=Path, help="private browser state inventory JSON")
    parser.add_argument("capture", type=Path, help="private browser event recording JSON")
    parser.add_argument("--state-diagnostics", type=Path, metavar="FILE",
                        help="write private evidence for each expected screen to a new file")
    add_share_option(parser)
    args = parser.parse_args(argv)
    if args.state_diagnostics is not None and args.share_to is not None:
        parser.usage_error("run --share-to and --state-diagnostics separately")
    try:
        with args.inventory.open("rb") as inventory, args.capture.open("rb") as capture:
            report, diagnostics = evaluate_browser_map(
                read_bytes(inventory, MAX_BYTES), read_bytes(capture, MAX_BYTES),
                include_diagnostics=args.state_diagnostics is not None,
            )
    except (OSError, ValueError, RecursionError):
        print(
            "Invalid recorded browser evidence. Check the inventory, binding and event sequence.",
            file=sys.stderr,
        )
        return 1
    if diagnostics is not None:
        try:
            write_private_diagnostics(args.state_diagnostics, diagnostics)
        except OSError:
            print("Could not write private browser diagnostics.", file=sys.stderr)
            return 1
    if args.share_to is None:
        if not write_stdout(json_text(report)):
            return 1
    elif not publish_share(args.share_to, "browser-states", json_document(report)):
        return 1
    return 3 if report["status"] == "incomplete" else 0


if __name__ == "__main__":
    raise SystemExit(main())
