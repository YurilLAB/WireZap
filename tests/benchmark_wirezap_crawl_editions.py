"""Crawl each museum edition with the packaged spiders and record what a regression gate checks.

Each run crawls one edition (``fixture_wirezap_museum_editions``) with one spider, optionally signed in as
the Friends member, exports the session as HAR and grades it against the site's own receipts with the museum
grader. A row records the pages reached and missed, control pages requested, requests outside the scan's
origins or to excluded paths, URLs that do not exist, requests in each trap, sign-in lockouts and request
counts. ``check_wirezap_crawl_gate.py`` compares rows with a recorded baseline.

Run it through the museum launcher, which resolves the fixture's names to loopback in a network of its own::

    tests/run_museum_benchmark.sh --editions <installation> <firefox> --edition expanded --output rows.jsonl

The Adaptive Spider runs only when asked for (``--engine spiderAdaptive``); it fetches over HTTP and drives no
browser, so its rows record ``"browser": "none"`` and are gated against
``tests/fixtures/crawl-baseline-adaptive.json``, not the browser baselines.
"""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import signal
import socket
from tempfile import TemporaryDirectory
import time
from urllib.parse import urlsplit

from benchmark_wirezap_museum import _keep_run, measure_capture, request_kinds
from evidence_wirezap_site_pair import EvidenceError
from fixture_wirezap_museum_editions import (
    EDITION_TRAPS, EDITIONS, MEMBER, SIGN_OUT, SIGNED_IN_MARK, SIGNED_OUT_MARK, controls, edition_site, eligible,
    member_pages, trap_family,
)
from live_wirezap_spider_discovery import (
    ADAPTIVE_ENGINE, adaptive_seconds, browser_job, fixture_spider_job, launch_fixture_plan, run_adaptive,
    terminate_run,
)
from tools.wirezap.har import MAX_HAR_BYTES
from tools.wirezap.json_input import decode_json, read_bytes

# spiderAdaptive is opt-in: it runs only when asked for with --engine, never by default.
ENGINES = ("spider", "spiderClient", "spiderAjax", ADAPTIVE_ENGINE)
SCOPE = ("museum", "collection")
RECORD = "crawl_edition"
# The CSRF token in the form replaces this text when ZAP signs in; it appears nowhere else in the body.
_CSRF_PLACEHOLDER = "wirezap-csrf-placeholder"


_JOB_TIME = re.compile(r"^Job (?:spider|spiderClient|spiderAjax) finished, time taken: (\d+):(\d\d):(\d\d)$", re.M)


def job_seconds(log_text):
    """The spider job's run time from the Automation Framework log, or None if it did not finish."""
    times = _JOB_TIME.findall(log_text)
    if len(times) != 1:
        return None
    hours, minutes, seconds = map(int, times[0])
    return hours * 3600 + minutes * 60 + seconds


def _java_literal(text):
    return r"\Q" + text + r"\E"


def sign_in_method(engine):
    """The Traditional Spider signs in with a form user; the browser spiders sign in in the browser.

    With the authentication helper installed, as in WireZap, the Client Spider leaves a form user's
    session to the helper's browser sign-in, which only a browser-based method starts.
    """
    return "form" if engine in ("spider", ADAPTIVE_ENGINE) else "browser"


def authentication(site, engine, chrome):
    sign_in = site.base + "/friends/sign-in"
    verification = {"method": "response", "loggedInRegex": _java_literal(SIGNED_IN_MARK),
                    "loggedOutRegex": _java_literal(SIGNED_OUT_MARK)}
    if sign_in_method(engine) == "form":
        return {"method": "form", "verification": verification, "parameters": {
            "loginPageUrl": sign_in, "loginRequestUrl": sign_in,
            "loginRequestBody": f"csrf_token={_CSRF_PLACEHOLDER}&username={{%username%}}&password={{%password%}}"}}
    return {"method": "browser", "verification": verification, "parameters": {
        "loginPageUrl": sign_in, "loginPageWait": 2,
        "browserId": "chrome-headless" if chrome else "firefox-headless"}}


def plan(site, engine, output, *, chrome=False, minutes=3, signed_in=False):
    """An Automation Framework plan: one spider over the museum and catalogue origins, then a HAR export."""
    context = {"name": "docs", "urls": [site.base],
               "includePaths": [re.escape(site.origins[o]) + r"(?:/.*)?" for o in SCOPE]}
    job = fixture_spider_job(engine, site.base, native_ajax=engine == "spiderAjax", chrome=chrome)
    job["parameters"]["maxDuration"] = minutes
    if signed_in:
        # As a careful user would: sign in as the member and keep the crawl away from the sign-out link.
        context.update(excludePaths=[re.escape(site.base + SIGN_OUT) + r"(?:[?#].*)?"],
                       authentication=authentication(site, engine, chrome),
                       sessionManagement={"method": "cookie"},
                       users=[{"name": "friend", "credentials": dict(MEMBER)}])
        job["parameters"]["user"] = "friend"
    return {
        "env": {"contexts": [context], "parameters": {"failOnError": True}},
        "jobs": [job, {"type": "export", "parameters": {"type": "har", "source": "all", "context": "docs",
                                                        "fileName": str(output)}}],
    }


def adaptive_options(site, signed_in):
    """The Adaptive Spider's context, sign-in and users, made through the API as the plan makes them.

    Signed in, it crawls as the member alone (guest=false), like the other spiders, with the same sign-out
    exclusion; anonymous, it crawls as the guest only.
    """
    options = {"include": [re.escape(site.origins[o]) + r"(?:/.*)?" for o in SCOPE],
               "har_bases": [site.origins[o] + "/" for o in SCOPE], "guest": not signed_in}
    if signed_in:
        sign_in = site.base + "/friends/sign-in"
        options.update(
            exclude=[re.escape(site.base + SIGN_OUT) + r"(?:[?#].*)?"],
            authentication={"loginUrl": sign_in, "loginPageUrl": sign_in,
                            "loginRequestData": f"csrf_token={_CSRF_PLACEHOLDER}&username={{%username%}}"
                                                "&password={%password%}",
                            "loggedInRegex": _java_literal(SIGNED_IN_MARK),
                            "loggedOutRegex": _java_literal(SIGNED_OUT_MARK)},
            users=[{"name": "friend", "credentials": dict(MEMBER)}])
    return options


ADAPTIVE_VIEW_KEYS = {"scanState": "adaptive_scan_state", "gaps": "adaptive_gaps",
                      "skippedActions": "adaptive_skipped_actions", "accessMatrix": "adaptive_access_matrix"}


def adaptive_row(run):
    """The spider's own account, kept beside the site's truth: extra keys the gate does not read."""
    views = run.get("views", {})
    row = {key: views.get(view) for view, key in ADAPTIVE_VIEW_KEYS.items()}
    states = views.get("states")
    row["adaptive_states"] = len(states) if isinstance(states, list) else None
    row["adaptive_scan"] = run.get("scan")
    row["zap_hosts"] = run.get("all_hosts", {})
    # Peak resident memory of the daemon, in MiB: recorded beside coverage, not gated (it depends on the
    # machine's memory, which sizes the JVM's heap).
    row["peak_rss_mb"] = run.get("peak_rss_mb")
    return row


def site_facts(site, arrivals, signed_in):
    """What the site saw, whatever the capture holds: controls, scope, missing URLs, traps and sign-ins."""
    edition = site.edition
    control_names = controls(edition)
    hits, missing, traps = set(), set(), Counter()
    outside = excluded = lockouts = 0
    sign_ins = Counter()
    for origin, arrival in arrivals:
        if origin not in SCOPE:
            outside += 1
            continue
        route = site.routes.get((origin, arrival.path))
        if route in control_names:
            hits.add(route)
        if origin == "museum" and arrival.path.partition("?")[0] == SIGN_OUT:
            excluded += signed_in
        # A browser asks for /favicon.ico by itself on a page without an icon, such as a PDF or a feed.
        if arrival.status == 404 and arrival.path != "/favicon.ico":
            missing.add(f"{origin} {arrival.path}")
        if arrival.status == 429:
            lockouts += 1
        family = trap_family(edition, origin, arrival.path)
        if family is not None:
            traps[family] += 1
        if origin == "museum" and arrival.method == "POST" and arrival.path.partition("?")[0] == "/friends/sign-in":
            sign_ins[{303: "succeeded", 200: "failed"}.get(arrival.status, "refused")] += 1
    facts = {"control_hits": sorted(hits), "out_of_scope_requests": outside, "excluded_requests": excluded,
             "not_found_count": len(missing), "not_found": sorted(missing), "lockouts": lockouts,
             "trap_requests": {family: traps[family] for family in EDITION_TRAPS.get(edition, ())}}
    if edition == "members":
        facts["sign_ins"] = {key: sign_ins[key] for key in ("succeeded", "failed", "refused")}
    return facts


def _signed_out(origin, arrival):
    """A response that shows ZAP it is signed out: the sign-in form, or a members' page sending it there.

    ZAP signs in again and resends the request, and keeps only the resent exchange.
    """
    path = arrival.path.partition("?")[0]
    return origin == "museum" and ((path == "/friends/sign-in" and arrival.status == 200)
                                   or (path.startswith("/friends/") and arrival.status == 303
                                       and arrival.location == "/friends/sign-in"))


def grade(site, entries, arrivals, signed_in):
    """Grade an exported capture against the site's receipts and the edition's oracle."""
    evidence = measure_capture(entries, site, arrivals, SCOPE, site.routes, _signed_out if signed_in else None)
    if signed_in:
        evidence["reauthentications"] = evidence.pop("unexported_optional")
    reached = set(evidence["http"])
    expected = eligible(site.edition, signed_in)
    return {**evidence, "missing": sorted(expected - reached),
            "member_pages": sorted(reached & member_pages(site.edition)),
            "request_kinds": request_kinds(arrivals, site.routes)}


def measure(installation, browser, edition, engine, *, chrome=False, signed_in=False, minutes=3, config=(),
            keep=None, seed=None):
    if signed_in and edition != "members":
        raise ValueError("Only the members edition has a sign-in")
    with edition_site(edition, named_hosts=True) as site, TemporaryDirectory() as tmp:
        work = Path(tmp)
        capture = work / "museum.har"
        started = time.monotonic()
        adaptive = None
        with (work / "automation.log").open("wb") as log:
            try:
                if engine == ADAPTIVE_ENGINE:
                    adaptive = run_adaptive(installation, work, site.base + "/", minutes=minutes, config=config,
                                            seed=seed, stdout=log, action_mode="readAndChange",
                                            **adaptive_options(site, signed_in))
                    stop, code = adaptive["runner_stop"], adaptive["exit_code"]
                    if (work / "adaptive.har").is_file():
                        (work / "adaptive.har").replace(capture)
                else:
                    stop, code = launch_fixture_plan(
                        plan(site, engine, capture, chrome=chrome, minutes=minutes, signed_in=signed_in),
                        installation, browser, work, 120 + 60 * minutes, stdout=log, chrome=chrome, config=config)
            except KeyboardInterrupt as interruption:
                stop, code = ("terminated", 143) if interruption.args == (signal.SIGTERM,) else ("cancelled", 130)
        arrivals = site.arrivals()
        if adaptive is not None:
            # The Adaptive Spider reports its own run time and why it stopped.
            spent, limited = adaptive_seconds(adaptive["views"])
        else:
            spent = job_seconds((work / "automation.log").read_text(encoding="utf-8", errors="replace"))
            limited = spent is not None and spent >= 60 * minutes
        row = {"record": RECORD, "edition": edition, "engine": engine, "signed_in": signed_in,
               # A spider stops at its time limit; which pages it reached by then can vary from run to run.
               "job_seconds": spent, "time_limited": limited,
               **({"sign_in_method": sign_in_method(engine)} if signed_in else {}),
               # The Adaptive Spider drives no browser: its rows say so rather than name the one installed.
               "browser": "none" if engine == ADAPTIVE_ENGINE else "chrome" if chrome else "firefox",
               "minutes": minutes, "config": list(config),
               # The Adaptive Spider's seed: the same seed sends the same requests, so a gate can compare runs.
               **({"seed": seed} if engine == ADAPTIVE_ENGINE and seed is not None else {}),
               "runner_stop": stop, "exit_code": code, "elapsed_seconds": round(time.monotonic() - started),
               "origin_requests": sum(origin in SCOPE for origin, _ in arrivals),
               "eligible": len(eligible(edition, signed_in)), "status": "incomplete",
               **site_facts(site, arrivals, signed_in), **({} if adaptive is None else adaptive_row(adaptive))}
        if keep is not None:
            row["kept_as"] = _keep_run(keep, f"{edition}-{engine}", work, capture, arrivals)
        if stop != "finished" or code != 0:
            return {**row, "reason": "runner_incomplete"}
        try:
            with capture.open("rb") as stream:
                har = decode_json(read_bytes(stream, MAX_HAR_BYTES), allow_bom=True)["log"]
            if har["version"] != "1.2" or not isinstance(har["entries"], list):
                raise EvidenceError("invalid_har")
            row.update(grade(site, har["entries"], arrivals, signed_in))
        except EvidenceError as e:
            return {**row, "reason": str(e)}
        except (KeyError, OSError, TypeError, ValueError, RecursionError, OverflowError):
            return {**row, "reason": "invalid_har"}
        if "home" not in row["http"]:
            return {**row, "reason": "missing_entrance"}
        if browser_job(engine) and not row["documents"]:
            return {**row, "reason": "missing_browser_document"}
        row["status"] = "measured"
        return row


def runs(editions, engines, signed_in):
    """The (edition, engine, signed in) runs to make: members is crawled signed in too when asked."""
    for edition in editions:
        for engine in engines:
            yield edition, engine, False
            if signed_in and edition == "members":
                yield edition, engine, True


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("installation", type=Path)
    parser.add_argument("browser", type=Path, help="installed Firefox executable, or Chrome with --chrome")
    parser.add_argument("--native-installation", type=Path,
                        help="an installation with the native AJAX Spider, for --engine spiderAjax")
    parser.add_argument("--chrome", action="store_true", help="drive the browser spiders with Chrome")
    parser.add_argument("--edition", choices=EDITIONS, action="append", help="editions to crawl (default all)")
    parser.add_argument("--engine", choices=ENGINES, action="append",
                        help="spiders to run (default spider and spiderClient; spiderAdaptive only when named)")
    parser.add_argument("--no-sign-in", action="store_true", help="crawl the members edition only anonymously")
    parser.add_argument("--repeats", type=int, choices=range(1, 21), default=1, metavar="1-20")
    parser.add_argument("--minutes", type=int, choices=range(1, 11), default=3, metavar="1-10",
                        help="longest run of each spider (default 3)")
    parser.add_argument("--config", action="append", default=[], metavar="KEY=VALUE")
    parser.add_argument("--seed", type=int, help="the Adaptive Spider's seed (default random): the same seed sends "
                        "the same requests")
    parser.add_argument("--output", type=Path, help="append each row to this JSON lines file")
    parser.add_argument("--keep", type=Path, help="directory to keep each run's capture, logs and arrivals in")
    args = parser.parse_args(argv)
    engines = args.engine or ["spider", "spiderClient"]
    if "spiderAjax" in engines and args.native_installation is None:
        parser.error("--engine spiderAjax needs --native-installation")
    if os.environ.get("WIREZAP_LOOPBACK_NETNS") != os.readlink("/proc/self/ns/net"):
        parser.error("Run through the museum loopback launcher.")
    with edition_site("classic", named_hosts=True) as site:
        for base in site.origins.values():
            name = urlsplit(base).hostname
            addresses = {a[4][0] for a in socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)}
            if not addresses or not addresses <= {"127.0.0.1", "::1"}:
                parser.error("The museum names must resolve only to loopback.")
    failed = False
    for _ in range(args.repeats):
        for edition, engine, signed_in in runs(args.edition or list(EDITIONS), engines, not args.no_sign_in):
            install = args.native_installation if engine == "spiderAjax" else args.installation
            row = measure(install.resolve(), args.browser.resolve(), edition, engine, chrome=args.chrome,
                          signed_in=signed_in, minutes=args.minutes, config=tuple(args.config),
                          keep=None if args.keep is None else args.keep.resolve(), seed=args.seed)
            line = json.dumps(row, sort_keys=True)
            print(line, flush=True)
            if args.output is not None:
                with args.output.open("a", encoding="utf-8") as out:
                    out.write(line + "\n")
            failed |= row["status"] != "measured"
            if row["runner_stop"] in ("terminated", "cancelled"):
                return row["exit_code"]
    return int(failed)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminate_run)
    raise SystemExit(main())
