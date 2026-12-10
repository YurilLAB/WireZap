"""Measure the three packaged providers against the two-origin public museum fixture."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
from tempfile import TemporaryDirectory
import time
from urllib.parse import urlsplit

from evidence_wirezap_site_pair import EvidenceError, _field, _match_response, _response_body, reused_copy
from fixture_wirezap_museum import HELD_OUT, ROUTES, museum_site
from fixture_wirezap_site_pair import RECEIPT_HEADER, receipt_fetch_metadata
from live_wirezap_spider_discovery import (
    fixture_spider_job, har_headers, launch_fixture_plan, terminate_run,
)
from tools.wirezap.har import MAX_HAR_BYTES
from tools.wirezap.json_input import decode_json, read_bytes


ENGINES = ("spider", "spiderClient", "spiderAjax")
SCOPES = {"both": ("museum", "collection"), "museum-only": ("museum",)}


def _plan(site, engine, scope, output, chrome=False, browsers=1, minutes=1):
    # Only the museum entrance is a seed. An allowed catalogue origin is not a starting URL.
    context = {"name": "docs", "urls": [site.base],
               "includePaths": [re.escape(site.origins[o]) + r"(?:/.*)?" for o in SCOPES[scope]]}
    job = fixture_spider_job(engine, site.base, native_ajax=engine == "spiderAjax", chrome=chrome, browsers=browsers)
    job["parameters"]["maxDuration"] = minutes
    return {
        "env": {"contexts": [context], "parameters": {"failOnError": True}},
        "jobs": [job,
                 {"type": "export", "parameters": {"type": "har", "source": "all", "context": "docs",
                                                    "fileName": str(output)}}],
    }


def _empty_reference(request, response, headers, allowed):
    content = response["content"]
    return (request["method"] == "GET" and request["url"] in allowed and not headers
            and not response.get("redirectURL") and _response_body(response) == b""
            and all(type(n) in (int, float) and n == 0 for n in
                    (response.get("bodySize"), content.get("size"), content.get("compression", 0))))


def _check_target(url, site, origin, arrival):
    base = site.origins[origin]
    if url == base:
        url += "/"
    if not url.startswith(base + "/") or hashlib.sha256(
            url[len(base):].encode("latin-1")).hexdigest() != arrival.target_sha256:
        raise EvidenceError("origin_or_target_mismatch")


def _same_record(entry, other):
    """Tell whether two exported entries are one exchange recorded twice.

    Everything must match but ZAP's own IDs and the parsed cookie list, whose session cookie expiry the
    exporter fills in when it writes each entry; the Set-Cookie fields themselves must match.
    """
    def exchange(item):
        response = item.get("response")
        if isinstance(response, dict):
            response = {key: value for key, value in response.items() if key != "cookies"}
        return item.get("startedDateTime"), item.get("request"), response
    return exchange(entry) == exchange(other)


def measure_capture(entries, site, arrivals, allowed_origins, routes=ROUTES, optional=None):
    """Require a matching origin receipt for each credited request and report scope escapes.

    A reused copy carries the receipt of the exchange it repeats. It counts separately, after
    that exchange is matched, and never as a page GET or a document request at the origin.
    routes maps (origin, target) to a route name; a site's expected_body may return None for a
    route whose body changes from visit to visit, which then skips the body check. optional(origin,
    arrival) names exchanges the capture may lack, such as a response that made ZAP sign in again
    and resend the request; the result counts those it lacks as unexported_optional. With optional
    set, an entry that repeats a matched exchange exactly, as when ZAP keeps one sign-in exchange
    under two history types, counts as a duplicate_record instead of a second exchange.
    """
    expected = {}
    references = {site.base, site.base + "/"}
    outside = 0
    for origin, arrival in arrivals:
        if origin not in allowed_origins:
            outside += 1
            continue
        if arrival.receipt in expected:
            raise EvidenceError("duplicate_origin_receipt")
        expected[arrival.receipt] = (origin, arrival)
        # The Sites tree lists a folder entry for each parent of every response from the site, whatever its
        # status: ZAP adds 404s and redirects to the tree too. A folder entry is never credited.
        if arrival.path.startswith("/"):
            base = site.origins[origin]
            references.update((base, base + "/"))
            parent = arrival.path.partition("?")[0].rpartition("/")[0]
            while parent:
                references.add(base + parent)
                parent = parent.rpartition("/")[0]

    gets, documents, reused = Counter(), Counter(), Counter()
    matched, copies, first = {}, [], {}
    duplicates = 0
    for entry in entries:
        if not isinstance(entry, dict):
            raise EvidenceError("invalid_har")
        request, response = entry["request"], entry["response"]
        if (not isinstance(request, dict) or not isinstance(request.get("url"), str)
                or not isinstance(response, dict) or not isinstance(response.get("content"), dict)):
            raise EvidenceError("invalid_har")
        headers = har_headers(response)
        status = response["status"]
        if type(status) is not int or any(response.get(k) not in (None, "") for k in ("_error", "_failureText")):
            raise EvidenceError("invalid_transfer")
        if status == 0 and _empty_reference(request, response, headers, references):
            continue
        markers = _field(headers, RECEIPT_HEADER.lower())
        if len(markers) == 1 and reused_copy(headers):
            copies.append((request, response, headers, status, markers[0]))
            continue
        if (optional is not None and len(markers) == 1 and markers[0] in first
                and _same_record(entry, first[markers[0]])):
            duplicates += 1
            continue
        if len(markers) != 1 or markers[0] not in expected:
            raise EvidenceError("unmatched_receipt")
        first[markers[0]] = entry
        origin, arrival = matched[markers[0]] = expected.pop(markers[0])
        _check_target(request["url"], site, origin, arrival)
        if (request["method"] != arrival.method or status != arrival.status
                or receipt_fetch_metadata(har_headers(request)) != arrival.fetch_metadata):
            raise EvidenceError("request_or_status_mismatch")
        body = _match_response(response, headers, arrival)
        route = routes.get((origin, arrival.path))
        if route is not None and arrival.method == "GET" and status == 200:
            if _differs(site, origin, arrival.path, body):
                raise EvidenceError("edition_mismatch")
            gets[route] += 1
            if arrival.destination == "document":
                documents[route] += 1
    unexported = [pair for pair in expected.values() if optional is None or not optional(*pair)]
    if unexported:
        raise EvidenceError("missing_exported_exchange")
    for request, response, headers, status, marker in copies:
        if marker not in matched:
            raise EvidenceError("reused_without_origin_exchange")
        origin, arrival = matched[marker]
        _check_target(request["url"], site, origin, arrival)
        # The inventory only answers a GET with a complete 200 response.
        if request["method"] != "GET" or arrival.method != "GET" or status != 200 or arrival.status != 200:
            raise EvidenceError("request_or_status_mismatch")
        body = _match_response(response, headers, arrival)
        route = routes.get((origin, arrival.path))
        if route is not None:
            if _differs(site, origin, arrival.path, body):
                raise EvidenceError("edition_mismatch")
            reused[route] += 1
    return {"http": sorted(gets), "documents": sorted(documents),
            "successful_page_gets": sum(gets.values()), "repeat_page_gets": sum(gets.values()) - len(gets),
            "reused_page_gets": sum(reused.values()), "out_of_scope_requests": outside,
            **({} if optional is None else {"unexported_optional": len(expected), "duplicate_records": duplicates})}


def _differs(site, origin, path, body):
    expected = site.expected_body(origin, path)
    return expected is not None and body != expected


# Fetch metadata values other than document and navigate are recorded as digests.
_CORS = "sha256:" + hashlib.sha256(b"cors").hexdigest()


def request_kinds(arrivals, routes=ROUTES):
    """Count page GETs at the site by Fetch Metadata mode.

    Navigations are the browser's own page loads. The PTK browser extension reads
    pages again with cors fetches; a Traditional Spider request has no metadata.
    """
    kinds = {"navigate": 0, "cors": 0, "none": 0, "other": 0}
    for origin, arrival in arrivals:
        if arrival.method != "GET" or (origin, arrival.path) not in routes:
            continue
        modes = [value for name, value in arrival.fetch_metadata if name == "sec-fetch-mode"]
        if not modes:
            kinds["none"] += 1
        elif modes == ["navigate"]:
            kinds["navigate"] += 1
        elif modes == [_CORS]:
            kinds["cors"] += 1
        else:
            kinds["other"] += 1
    return kinds


def _keep_run(keep, engine, work, capture, arrivals):
    """Copy a run's capture, logs and the site's arrivals to keep, and return the name they share."""
    keep.mkdir(parents=True, exist_ok=True)
    stem = f"{engine}-{time.strftime('%Y%m%dT%H%M%S')}-{os.getpid()}"
    for source, suffix in ((capture, ".har"), (work / "automation.log", ".automation.log"),
                           (work / "profile" / "zap.log", ".zap.log")):
        if source.is_file():
            shutil.copyfile(source, keep / (stem + suffix))
    (keep / (stem + ".arrivals.json")).write_text(json.dumps(
        [{"origin": origin, **arrival._asdict()} for origin, arrival in arrivals]), encoding="utf-8")
    return stem


def measure(installation, browser, engine, scope, omit_link, chrome=False, cache_control="no-store", config=(),
            browsers=1, keep=None, minutes=1):
    with (museum_site(named_hosts=True, omit_object_link=omit_link, cache_control=cache_control) as site,
          TemporaryDirectory() as tmp):
        work = Path(tmp)
        capture = work / "museum.har"
        started = time.monotonic()
        with (work / "automation.log").open("wb") as log:
            try:
                stop, code = launch_fixture_plan(_plan(site, engine, scope, capture, chrome, browsers, minutes),
                                                 installation, browser, work, 100 + 60 * minutes, stdout=log,
                                                 chrome=chrome, config=config)
            except KeyboardInterrupt as interruption:
                stop, code = ("terminated", 143) if interruption.args == (signal.SIGTERM,) else ("cancelled", 130)
        elapsed = round(time.monotonic() - started)
        arrivals = site.arrivals()
        kept = None if keep is None else _keep_run(keep, engine, work, capture, arrivals)
        forbidden = HELD_OUT | ({"tide-block"} if omit_link else set())
        # Count boundary crossings and disconnected routes even after an interrupted run or filtered export.
        outside = sum(origin not in SCOPES[scope] for origin, _ in arrivals)
        unexpected = sorted({ROUTES.get((origin, arrival.path)) for origin, arrival in arrivals} & forbidden)
        row = {"engine": engine, "browser": "chrome" if chrome else "firefox", "scope": scope,
               "cache_control": cache_control, "config": list(config),
               "removed_object_link": omit_link, "elapsed_seconds": elapsed,
               "request_kinds": request_kinds(arrivals),
               "runner_stop": stop, "exit_code": code, "origin_requests": len(arrivals),
               "provider_budget_seconds": 60 * minutes, "provider_stop_reason": "unobserved",
               "out_of_scope_requests": outside, "control_hits": unexpected, "status": "incomplete"}
        if engine != "spider":
            row["client_browsers"] = browsers
        if kept is not None:
            row["kept_as"] = kept
        if stop != "finished" or code != 0:
            return {**row, "reason": "runner_incomplete"}
        try:
            with capture.open("rb") as stream:
                har = decode_json(read_bytes(stream, MAX_HAR_BYTES), allow_bom=True)["log"]
            if har["version"] != "1.2" or not isinstance(har["entries"], list):
                raise EvidenceError("invalid_har")
            evidence = measure_capture(har["entries"], site, arrivals, SCOPES[scope])
        except EvidenceError as e:
            return {**row, "reason": str(e)}
        except (KeyError, OSError, TypeError, ValueError, RecursionError, OverflowError):
            return {**row, "reason": "invalid_har"}
        reached = set(evidence["http"])
        row.update(evidence, missing=sorted(_eligible_pages(scope, omit_link) - reached))
        if outside or unexpected or "home" not in reached:
            return {**row, "reason": "scope_or_control_violation" if outside or unexpected else "missing_entrance"}
        if engine in ("spiderClient", "spiderAjax") and not evidence["documents"]:
            return {**row, "reason": "missing_browser_document"}
        row["status"] = "measured"
        return row


def _eligible_pages(scope, omit_link):
    pages = {route for (origin, _), route in ROUTES.items() if origin in SCOPES[scope]} - HELD_OUT
    if omit_link:
        pages.discard("tide-block")
    return pages


def _consistent_measurement(row, eligible):
    for key in ("http", "documents", "missing"):
        routes = row.get(key)
        if not isinstance(routes, list) or any(not isinstance(route, str) for route in routes):
            return False
        if len(routes) != len(set(routes)):
            return False
    pages = set(row["http"])
    documents = set(row["documents"])
    if ("home" not in pages or not documents <= pages <= eligible or set(row["missing"]) != eligible - pages
            or (row["engine"] != "spider" and not documents)):
        return False
    for key in ("origin_requests", "successful_page_gets", "repeat_page_gets", "out_of_scope_requests", "exit_code"):
        if type(row.get(key)) is not int:
            return False
    # Rows recorded before WireZap reused crawl responses have no reused count.
    reused = row.get("reused_page_gets", 0)
    if type(reused) is not int or reused < 0:
        return False
    return (row.get("status") == "measured" and row.get("runner_stop") == "finished"
            and row["exit_code"] == 0 and row["out_of_scope_requests"] == 0 and row.get("control_hits") == []
            and len(pages) <= row["successful_page_gets"] <= row["origin_requests"]
            and row["repeat_page_gets"] == row["successful_page_gets"] - len(pages))


def summarize_team(rows):
    """Report overlap only for finished provider rows whose counts and route sets agree."""
    if (not isinstance(rows, (list, tuple)) or len(rows) != len(ENGINES)
            or any(not isinstance(row, dict) for row in rows)
            or tuple(row.get("engine") for row in rows) != ENGINES):
        return {"status": "incomplete"}
    scope = rows[0].get("scope")
    omit_link = rows[0].get("removed_object_link")
    if not isinstance(scope, str) or scope not in SCOPES or type(omit_link) is not bool:
        return {"status": "incomplete"}
    eligible = _eligible_pages(scope, omit_link)
    if any(row.get("scope") != scope or row.get("removed_object_link") is not omit_link
           or not _consistent_measurement(row, eligible) for row in rows):
        return {"status": "incomplete"}
    seen = set()
    contributions = {}
    for row in rows:
        pages = set(row["http"])
        contributions[row["engine"]] = {"new": sorted(pages - seen), "overlap": sorted(pages & seen)}
        seen.update(pages)
    return {"status": "measured", "http": sorted(seen),
            "documents": sorted(set().union(*(row["documents"] for row in rows))),
            "contributions_in_listed_order": contributions}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("installation", type=Path)
    parser.add_argument("native_installation", type=Path)
    parser.add_argument("firefox", type=Path, help="installed Firefox executable, or Chrome with --chrome")
    parser.add_argument("--scope", choices=SCOPES, default="both")
    parser.add_argument("--omit-object-link", action="store_true")
    parser.add_argument("--chrome", action="store_true", help="drive the browser spiders with Chrome")
    parser.add_argument("--no-cache-control", action="store_true",
                        help="serve pages without Cache-Control: no-store, as many sites do")
    parser.add_argument("--config", action="append", default=[], metavar="KEY=VALUE",
                        help="a further ZAP option, such as wirezap.crawl.reuse.uncacheable=true")
    parser.add_argument("--client-browsers", type=int, choices=range(1, 9), default=1, metavar="1-8",
                        help="browsers for each browser spider (default 1)")
    parser.add_argument("--engines", default=",".join(ENGINES),
                        help="comma-separated providers to run; the team summary needs all three")
    parser.add_argument("--minutes", type=int, choices=range(1, 11), default=1, metavar="1-10",
                        help="longest run of each provider (default 1)")
    parser.add_argument("--keep", type=Path, help="directory to keep each run's capture, logs and arrivals in")
    args = parser.parse_args()
    engines = tuple(args.engines.split(","))
    if not engines or len(set(engines)) != len(engines) or not set(engines) <= set(ENGINES):
        parser.error(f"--engines takes a subset of {','.join(ENGINES)}")
    if os.environ.get("WIREZAP_LOOPBACK_NETNS") != os.readlink("/proc/self/ns/net"):
        parser.error("Run through the museum loopback launcher.")
    with museum_site(named_hosts=True) as site:
        for base in site.origins.values():
            name = urlsplit(base).hostname
            addresses = {a[4][0] for a in socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)}
            if not addresses or not addresses <= {"127.0.0.1", "::1"}:
                parser.error("Museum origins must resolve exclusively to loopback.")
    rows = []
    for engine in (engine for engine in ENGINES if engine in engines):
        install = args.native_installation if engine == "spiderAjax" else args.installation
        row = measure(install.resolve(), args.firefox.resolve(), engine, args.scope, args.omit_object_link,
                      args.chrome, None if args.no_cache_control else "no-store", tuple(args.config),
                      args.client_browsers, None if args.keep is None else args.keep.resolve(), args.minutes)
        rows.append(row)
        print(json.dumps(row, sort_keys=True), flush=True)
        if row["runner_stop"] in ("terminated", "cancelled"):
            break
    team = summarize_team(rows)
    print(json.dumps({"team": team, "scope": args.scope, "removed_object_link": args.omit_object_link},
                     sort_keys=True), flush=True)
    if rows[-1]["runner_stop"] in ("terminated", "cancelled"):
        return rows[-1]["exit_code"]
    if engines != ENGINES:
        return int(any(row["status"] != "measured" for row in rows))
    return int(team["status"] != "measured")


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminate_run)
    raise SystemExit(main())
