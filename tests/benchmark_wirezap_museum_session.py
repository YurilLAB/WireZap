"""Measure a Traditional then Client run on the fixed loopback museum in one ZAP session."""

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import signal
import socket
from tempfile import TemporaryDirectory
from threading import Event, Thread
import time
from urllib.parse import urlsplit

from benchmark_wirezap_museum import SCOPES, _plan, measure_capture, request_kinds
from evidence_wirezap_site_pair import EvidenceError, _field
from fixture_wirezap_museum import HELD_OUT, ROUTES, museum_site
from fixture_wirezap_site_pair import RECEIPT_HEADER
from live_wirezap_spider_discovery import har_headers, launch_fixture_plan, terminate_run
from tools.wirezap.har import MAX_HAR_BYTES
from tools.wirezap.json_input import decode_json, read_bytes


TIMEOUT = 210
INVALID_CAPTURE = (KeyError, OSError, TypeError, ValueError, RecursionError, OverflowError)


def _capture(path):
    with path.open("rb") as stream:
        har = decode_json(read_bytes(stream, MAX_HAR_BYTES), allow_bom=True)["log"]
    if har["version"] != "1.2" or not isinstance(har["entries"], list):
        raise EvidenceError("invalid_har")
    return har["entries"]


def _plan_session(site, scope, work, chrome=False, browsers=1):
    plan = _plan(site, "spider", scope, work / "before.har")
    # The file gate lasts longer than the run's hard deadline. Only a verified first stage releases it.
    plan["jobs"].append({"type": "delay", "parameters": {"time": "10:00", "fileName": str(work / "verified")}})
    plan["jobs"].extend(_plan(site, "spiderClient", scope, work / "after.har", chrome, browsers)["jobs"])
    return plan


def _scope_results(arrivals, allowed, omit_link):
    forbidden = HELD_OUT | ({"tide-block"} if omit_link else set())
    return {"origin_requests": len(arrivals),
            "out_of_scope_requests": sum(origin not in allowed for origin, _ in arrivals),
            "control_hits": sorted({ROUTES.get((origin, row.path)) for origin, row in arrivals} & forbidden)}


def _check_arrivals(arrivals, allowed, omit_link):
    observed = _scope_results(arrivals, allowed, omit_link)
    if observed["out_of_scope_requests"]:
        raise EvidenceError("out_of_scope_request")
    if observed["control_hits"]:
        raise EvidenceError("disconnected_route_requested")


def _receipt(entry):
    if not isinstance(entry, dict) or not isinstance(entry.get("response"), dict):
        raise EvidenceError("invalid_har")
    markers = _field(har_headers(entry["response"]), RECEIPT_HEADER.lower())
    if len(markers) > 1:
        raise EvidenceError("multiple_receipt_headers")
    return markers[0] if markers else None


@dataclass
class Checkpoint:
    entries: list
    arrivals: tuple
    evidence: dict


def verify_checkpoint(entries, site, arrivals, allowed, omit_link):
    _check_arrivals(arrivals, allowed, omit_link)
    evidence = measure_capture(entries, site, arrivals, allowed)
    if "home" not in evidence["http"]:
        raise EvidenceError("no_verified_museum_entrance")
    return Checkpoint(entries, arrivals, evidence)


def _wait_for_checkpoint(site, work, allowed, omit_link, stopped, state):
    previous = None
    path = work / "before.har"
    while not stopped.is_set():
        try:
            stat = path.stat()
            fingerprint = stat.st_size, stat.st_mtime_ns
            if fingerprint != previous:
                previous = fingerprint
                checkpoint = verify_checkpoint(_capture(path), site, site.arrivals(), allowed, omit_link)
                (work / "verified").touch(exist_ok=False)
                state["checkpoint"] = checkpoint
                return
        except FileNotFoundError:
            pass
        except EvidenceError as error:
            state["reason"] = str(error)
        except INVALID_CAPTURE:
            # The exporter can still be writing the first HAR.
            state["reason"] = "invalid_checkpoint_capture"
        stopped.wait(0.1)


def later_arrivals(first, arrivals):
    """Return the arrivals that were not in the first stage's snapshot.

    The site lists arrivals by origin, not in time order, so the first stage's share is found
    by its receipts, not by position.
    """
    seen = {row.receipt for _, row in first}
    return [(origin, row) for origin, row in arrivals if row.receipt not in seen]


def grade_final(checkpoint, entries, site, arrivals, allowed, omit_link):
    """Use both snapshots to verify receipts, counting only post-checkpoint arrivals in the second stage."""
    _check_arrivals(arrivals, allowed, omit_link)
    first_ids = {row.receipt for _, row in checkpoint.arrivals}
    fresh = []
    for origin in site.origins:
        first = [row for name, row in checkpoint.arrivals if name == origin]
        final = [row for name, row in arrivals if name == origin]
        if final[:len(first)] != first:
            raise EvidenceError("origin_log_changed")
        fresh.extend((origin, row) for row in final[len(first):])
    fresh_ids = {row.receipt for _, row in fresh}
    if len(fresh_ids) != len(fresh) or first_ids & fresh_ids:
        raise EvidenceError("duplicate_origin_receipt")

    marked = [(_receipt(entry), entry) for entry in entries]
    visible_ids = {marker for marker, _ in marked if marker is not None}
    retained = first_ids & visible_ids
    counts = {"first_stage_receipts": len(first_ids), "first_receipts_in_final_export": len(retained),
              "second_stage_receipts": len(fresh), "second_receipts_in_final_export": len(fresh_ids & visible_ids)}
    # The export may omit older exchanges. Restore only independently verified first-stage
    # receipts. A duplicate, changed exchange, invalid placeholder or unexported new receipt still fails.
    archived_ids = first_ids - retained
    archived = [entry for entry in checkpoint.entries if _receipt(entry) in archived_ids]
    try:
        if fresh_ids - visible_ids:
            raise EvidenceError("missing_exported_exchange")
        measure_capture(archived + entries, site, arrivals, allowed)
        second = measure_capture([entry for marker, entry in marked if marker in fresh_ids], site, fresh, allowed)
    except EvidenceError as error:
        raise EvidenceError(str(error), counts) from error
    if not second["documents"]:
        raise EvidenceError("no_new_client_document_receipt", counts)

    before_pages = set(checkpoint.evidence["http"])
    after_pages = set(second["http"])
    before_documents = set(checkpoint.evidence["documents"])
    after_documents = set(second["documents"])
    revisits = sum(row.method == "GET" and row.status == 200 and ROUTES.get((origin, row.path)) in before_pages
                   for origin, row in fresh)
    return {"second_stage": second, "receipts": counts, "client_stage_gets_to_previously_reached_pages": revisits,
            "new_in_client_stage": sorted(after_pages - before_pages),
            "requested_in_both_stages": sorted(before_pages & after_pages),
            "first_stage_only": sorted(before_pages - after_pages),
            "union_http": sorted(before_pages | after_pages),
            "first_document_on_previously_fetched_pages": sorted((after_documents - before_documents) & before_pages),
            "union_documents": sorted(before_documents | after_documents)}


def _require_loopback(site):
    if os.environ.get("WIREZAP_LOOPBACK_NETNS") != os.readlink("/proc/self/ns/net"):
        raise ValueError("Run through the museum loopback launcher.")
    for base in site.origins.values():
        host = urlsplit(base).hostname
        addresses = {row[4][0] for row in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)}
        if not addresses or not addresses <= {"127.0.0.1", "::1"}:
            raise ValueError("The museum fixture must resolve exclusively to loopback.")


def measure_session(installation, browser, scope="both", omit_link=False, chrome=False, cache_control="no-store",
                    config=(), browsers=1):
    allowed = SCOPES[scope]
    with (museum_site(named_hosts=True, omit_object_link=omit_link, cache_control=cache_control) as site,
          TemporaryDirectory() as tmp):
        _require_loopback(site)
        work = Path(tmp)
        state, stopped = {}, Event()
        watcher = Thread(target=_wait_for_checkpoint, args=(site, work, allowed, omit_link, stopped, state))
        watcher.start()
        started = time.monotonic()
        try:
            with (work / "automation.log").open("wb") as log:
                stop, code = launch_fixture_plan(_plan_session(site, scope, work, chrome, browsers), installation,
                                                 browser, work, TIMEOUT, stdout=log, chrome=chrome, config=config)
        except KeyboardInterrupt as interruption:
            stop, code = ("terminated", 143) if interruption.args == (signal.SIGTERM,) else ("cancelled", 130)
        finally:
            stopped.set()
            watcher.join()
        elapsed = round(time.monotonic() - started)
        arrivals = site.arrivals()
        result = {"session": ["spider", "spiderClient"], "browser": "chrome" if chrome else "firefox",
                  "scope": scope, "removed_object_link": omit_link,
                  "cache_control": cache_control, "config": list(config),
                  "client_browsers": browsers, "elapsed_seconds": elapsed,
                  "runner_stop": stop, "exit_code": code, "status": "incomplete",
                  **_scope_results(arrivals, allowed, omit_link)}
        if stop in ("terminated", "cancelled"):
            return {**result, "reason": "session_interrupted"}
        if "checkpoint" not in state:
            return {**result, "reason": state.get("reason", "no_verified_checkpoint")}
        checkpoint = state["checkpoint"]
        if stop != "finished" or code != 0:
            return {**result, "reason": "session_did_not_finish"}
        result["first_stage"] = checkpoint.evidence
        result["client_request_kinds"] = request_kinds(later_arrivals(checkpoint.arrivals, arrivals))
        try:
            assessment = grade_final(checkpoint, _capture(work / "after.har"), site, arrivals, allowed, omit_link)
        except EvidenceError as error:
            return {**result, "reason": str(error), "receipt_counts": error.details}
        except INVALID_CAPTURE:
            return {**result, "reason": "invalid_final_capture"}
        return {**result, **assessment, "status": "measured"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("installation", type=Path)
    parser.add_argument("firefox", type=Path, help="installed Firefox executable, or Chrome with --chrome")
    parser.add_argument("--scope", choices=SCOPES, default="both")
    parser.add_argument("--omit-object-link", action="store_true")
    parser.add_argument("--chrome", action="store_true", help="drive the Client Spider with Chrome")
    parser.add_argument("--no-cache-control", action="store_true",
                        help="serve pages without Cache-Control: no-store, as many sites do")
    parser.add_argument("--config", action="append", default=[], metavar="KEY=VALUE",
                        help="a further ZAP option, such as wirezap.crawl.reuse.uncacheable=true")
    parser.add_argument("--client-browsers", type=int, choices=range(1, 9), default=1, metavar="1-8",
                        help="browsers for the Client Spider stage (default 1)")
    args = parser.parse_args()
    result = measure_session(args.installation.resolve(), args.firefox.resolve(), args.scope, args.omit_object_link,
                             args.chrome, None if args.no_cache_control else "no-store", tuple(args.config),
                             args.client_browsers)
    print(json.dumps(result, sort_keys=True), flush=True)
    if result["runner_stop"] in ("terminated", "cancelled"):
        return result["exit_code"]
    return int(result["status"] != "measured")


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminate_run)
    raise SystemExit(main())
