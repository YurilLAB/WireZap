"""Check that crawl response reuse never hides a change on a dynamic, signed-in site.

Runs the packaged spiders against ``fixture_wirezap_dynamic`` with reuse off, on by default and
on for responses that forbid it, then grades the exported HAR: a reused copy is stale when the
state it shows had already changed when the crawler asked for it.

Run it in a loopback-only namespace::

    unshare --net -- python3 tests/with_loopback_only.py --inside "$(readlink /proc/self/ns/net)" \\
        python3 tests/benchmark_wirezap_dynamic.py <package> <native-package> <chrome> --chrome
"""

import argparse
from collections import Counter
from datetime import datetime
import json
import os
from pathlib import Path
import signal
from statistics import mean
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from evidence_wirezap_site_pair import EvidenceError, _field, _response_body, reused_copy
from fixture_wirezap_dynamic import REACHABLE, SIDE_EFFECTS, dynamic_site, route
from fixture_wirezap_ledger import Routes, stamp
from live_wirezap_spider_discovery import (
    fixture_spider_job, har_headers, launch_fixture_plan, terminate_run,
)
from tools.wirezap.har import MAX_HAR_BYTES
from tools.wirezap.json_input import decode_json, read_bytes


ENGINES = ("spider", "spiderClient", "spiderAjax", "shared")
MODES = {
    "off": ("wirezap.crawl.reuse.maxAge=0",),
    "default": (),
    "uncacheable": ("wirezap.crawl.reuse.uncacheable=true",),
}
# A change this close to the request may have raced it.
GRACE_SECONDS = 0.25
# The browser's own read of a page it loaded this long ago may get the response that load received.
READ_AFTER_LOAD_MILLIS = 1000
# Statuses a site sends for a form it refuses: a missing or old CSRF token or one-time value.
REFUSED_FORM = frozenset({400, 403})
DYNAMIC = Routes(route, REACHABLE, SIDE_EFFECTS, lambda name, body: name == "members" and b"/members/cart" in body)


def plan(site, engine, output, chrome, minutes=1):
    context = {"name": "docs", "urls": [site.base], "includePaths": [site.base.replace(".", r"\.") + "(?:/.*)?"]}
    engines = ("spider", "spiderClient") if engine == "shared" else (engine,)
    jobs = [fixture_spider_job(e, site.base, native_ajax=e == "spiderAjax", chrome=chrome) for e in engines]
    for job in jobs:
        job["parameters"]["maxDuration"] = minutes
    jobs.append({"type": "export", "parameters": {"type": "har", "source": "all", "context": "docs",
                                                   "fileName": str(output)}})
    return {"env": {"contexts": [context], "parameters": {"failOnError": True}}, "jobs": jobs}


def _time(entry):
    return datetime.fromisoformat(entry["startedDateTime"].replace("Z", "+00:00")).timestamp()


def _browser_read(headers):
    """Tell whether the browser itself read a page, as an extension does, rather than loading it."""
    fields = har_headers(headers)
    return _field(fields, "sec-fetch-site") == ["none"] and _field(fields, "sec-fetch-dest") == ["empty"]


def _read_after_load(read, origin):
    """Tell whether a copy of a page answered the browser's read of the response its own load received.

    The last exchange for the URL that reached the site before the read must be a document load,
    at most ``READ_AFTER_LOAD_MILLIS`` earlier, with the same body. Such a copy repeats no action.
    HAR times have millisecond precision, so the gap is compared in whole milliseconds.
    """
    when, url, body = read
    earlier = [exchange for exchange in origin.get(url, ()) if exchange[0] <= when]
    if not earlier:
        return False
    loaded, document, loaded_body = max(earlier, key=lambda exchange: exchange[0])
    return document and round((when - loaded) * 1000) <= READ_AFTER_LOAD_MILLIS and loaded_body == body


def grade(entries, site, arrivals, routes=DYNAMIC):
    """Grade an exported capture against what the site served and when its state changed."""
    base = urlsplit(site.base)
    reached, copies, other_copies, stale, mismatched, side_effects = set(), 0, 0, [], 0, Counter()
    signed_in = 0
    # Exchanges with the site by URL, and copies of pages whose request changes the site that the
    # browser asked for as a read of a page.
    origin, side_effect_reads = {}, []
    for entry in entries:
        request, response = entry["request"], entry["response"]
        url = urlsplit(request["url"])
        if (url.scheme, url.netloc) != (base.scheme, base.netloc):
            raise EvidenceError("out_of_scope_entry")
        name = routes.route(url.path)
        copy = reused_copy(har_headers(response))
        if response["status"] != 200:
            if copy:
                raise EvidenceError("copy_of_other_response")
            continue
        if name is None:
            # A script, style sheet or other file the grader does not track.
            other_copies += bool(copy)
            continue
        body = _response_body(response)
        state = stamp(body)
        if state is None:
            raise EvidenceError("page_without_state")
        reached.add(name)
        if routes.signed_in(name, body):
            signed_in += 1
        when = _time(entry)
        key, shown = state
        current, since = site.version_at(key, when)
        late = shown < current and when - since > GRACE_SECONDS
        if not copy:
            origin.setdefault(request["url"], []).append((when, _field(har_headers(request), "sec-fetch-dest")
                                                          == ["document"], body))
        if copy:
            copies += 1
            if name in routes.side_effects:
                side_effects[name] += 1
                if _browser_read(request):
                    side_effect_reads.append((name, (when, request["url"], body)))
            if late:
                stale.append({"route": name, "shown": shown, "current": current,
                              "seconds": round(when - since, 3)})
        elif late:
            # The site's own record disagrees with a response it sent: the grader is wrong.
            mismatched += 1
    gets = [a for a in arrivals if a.method == "GET"]
    seen, repeated = set(), 0
    for arrival in gets:
        key = (arrival.path, arrival.query, arrival.sid)
        repeated += key in seen
        seen.add(key)
    return {
        "origin_gets": len(gets),
        "repeated_gets": repeated,
        "unsafe_requests": sum(a.method not in ("GET", "HEAD") for a in arrivals),
        "refused_forms": sum(a.method == "POST" and a.status in REFUSED_FORM for a in arrivals),
        "reused_copies": copies,
        "other_copies": other_copies,
        "stale_copies": len(stale),
        "max_stale_seconds": max((s["seconds"] for s in stale), default=0),
        "stale": stale,
        "side_effect_copies": dict(sorted(side_effects.items())),
        # Of those, the copies that answered the browser's read of the page its load had just received.
        "side_effect_reads_after_load": dict(sorted(Counter(
            name for name, read in side_effect_reads if _read_after_load(read, origin)).items())),
        "origin_mismatches": mismatched,
        "pages": len(reached & routes.reachable),
        "missing": sorted(routes.reachable - reached),
        "signed_in_pages": signed_in,
    }


def measure(installation, browser, engine, mode, chrome, rotate, keep=None, minutes=1):
    with dynamic_site(rotate=rotate) as site, TemporaryDirectory() as tmp:
        work = Path(tmp)
        capture = work / "dynamic.har"
        timeout = (2 if engine == "shared" else 1) * (60 * minutes + 110)
        with (work / "automation.log").open("wb") as log:
            stop, code = launch_fixture_plan(plan(site, engine, capture, chrome, minutes), installation, browser, work,
                                             timeout, stdout=log, chrome=chrome, config=MODES[mode])
        row = {"engine": engine, "mode": mode, "browser": "chrome" if chrome else "firefox",
               "runner_stop": stop, "exit_code": code, "status": "incomplete"}
        if stop != "finished" or code != 0:
            return {**row, "reason": "runner_incomplete"}
        try:
            with capture.open("rb") as stream:
                har = decode_json(read_bytes(stream, MAX_HAR_BYTES), allow_bom=True)["log"]
            row.update(grade(har["entries"], site, site.arrivals()))
        except EvidenceError as e:
            return {**row, "reason": str(e)}
        except (KeyError, OSError, TypeError, ValueError) as e:
            return {**row, "reason": "invalid_har: " + type(e).__name__}
        row["status"] = "measured"
        if keep is not None:
            keep.mkdir(parents=True, exist_ok=True)
            stem = f"{engine}-{mode}-{int(datetime.now().timestamp())}"
            (keep / (stem + ".har")).write_bytes(capture.read_bytes())
            (keep / (stem + ".arrivals.json")).write_text(json.dumps([a.__dict__ for a in site.arrivals()]))
        return row


def summarize(rows):
    groups = {}
    for row in rows:
        if row["status"] == "measured":
            groups.setdefault((row["engine"], row["mode"]), []).append(row)
    summary = []
    for (engine, mode), runs in sorted(groups.items()):
        summary.append({
            "engine": engine, "mode": mode, "runs": len(runs),
            **{f"{field}_mean": round(mean(r[field] for r in runs), 1)
               for field in ("origin_gets", "repeated_gets", "reused_copies", "pages", "signed_in_pages")},
            "pages_range": [min(r["pages"] for r in runs), max(r["pages"] for r in runs)],
            "stale_copies": sum(r["stale_copies"] for r in runs),
            "side_effect_copies": sum(sum(r["side_effect_copies"].values()) for r in runs),
            "side_effect_reads_after_load": sum(sum(r["side_effect_reads_after_load"].values()) for r in runs),
            "origin_mismatches": sum(r["origin_mismatches"] for r in runs),
        })
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("installation", type=Path)
    parser.add_argument("native_installation", type=Path)
    parser.add_argument("browser", type=Path, help="installed Firefox executable, or Chrome with --chrome")
    parser.add_argument("--chrome", action="store_true")
    parser.add_argument("--engines", default=",".join(ENGINES))
    parser.add_argument("--modes", default=",".join(MODES))
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--rotate", type=float, default=8.0, help="seconds between exhibit changes")
    parser.add_argument("--keep", type=Path, help="directory to keep each capture in")
    parser.add_argument("--minutes", type=int, default=1, help="longest run of each spider")
    args = parser.parse_args()
    if os.environ.get("WIREZAP_LOOPBACK_NETNS") != os.readlink("/proc/self/ns/net"):
        parser.error("Run through tests/with_loopback_only.py.")
    engines, modes = args.engines.split(","), args.modes.split(",")
    if not set(engines) <= set(ENGINES) or not set(modes) <= set(MODES) or args.repeats < 1:
        parser.error("Unknown engine or mode.")
    rows = []
    for repeat in range(args.repeats):
        for engine in engines:
            for mode in modes:
                install = args.native_installation if engine == "spiderAjax" else args.installation
                row = measure(install.resolve(), args.browser.resolve(), engine, mode, args.chrome, args.rotate,
                              args.keep, args.minutes)
                row["repeat"] = repeat + 1
                rows.append(row)
                print(json.dumps(row, sort_keys=True), flush=True)
    summary = summarize(rows)
    for line in summary:
        print(json.dumps({"summary": line}, sort_keys=True), flush=True)
    failed = [r for r in rows if r["status"] != "measured" or r["stale_copies"] or r["origin_mismatches"]]
    return int(bool(failed))


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminate_run)
    raise SystemExit(main())
