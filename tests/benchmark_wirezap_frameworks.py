"""Check crawl response reuse on Flask and Django sites, signed in the ways those sites sign in.

Runs the packaged spiders against ``fixture_wirezap_flask`` and ``fixture_wirezap_django`` with
reuse off, on by default and on for responses that forbid it, and grades each exported HAR as
``benchmark_wirezap_dynamic`` does: a reused copy is stale when the state it shows had already
changed when the crawler asked for it. It also counts forms the site refused, which a reused page
with an old CSRF token or one-time value would cause.

The sign-in systems:

* ``forms``: the crawler signs in, or signs up, through the site's own forms, as it finds them.
* ``bearer`` (Flask): ZAP sends ``Authorization: Bearer <token>`` on every request
  (``ZAP_AUTH_HEADER_VALUE``), the way a packaged scan of an API is signed in.
* ``user`` (Django): a ZAP context user signs in through Django's login form, CSRF token included,
  and the spiders crawl as that user.

It needs Flask and Django (``tests/framework-requirements.txt``). Run it in a loopback-only
namespace with a Python that has them::

    unshare --net -- python3 tests/with_loopback_only.py --inside "$(readlink /proc/self/ns/net)" \\
        <venv>/bin/python tests/benchmark_wirezap_frameworks.py <package> <chrome> --chrome
"""

import argparse
from datetime import datetime
import importlib
import json
import os
from pathlib import Path
import re
import signal
from statistics import mean
from tempfile import TemporaryDirectory

from benchmark_wirezap_dynamic import MODES, grade
from evidence_wirezap_site_pair import EvidenceError
from live_wirezap_spider_discovery import fixture_spider_job, launch_fixture_plan, terminate_run
from tools.wirezap.har import MAX_HAR_BYTES
from tools.wirezap.json_input import decode_json, read_bytes


SITES = {
    "flask": ("fixture_wirezap_flask", "flask_site", ("forms", "bearer")),
    "django": ("fixture_wirezap_django", "django_site", ("forms", "user")),
}
ENGINES = ("spider", "spiderClient", "shared")
USER = "reader"
CSRF_PLACEHOLDER = "wirezap-csrf-placeholder"


def _django_user(site):
    """A ZAP context user who signs in through Django's login form."""
    login = site.base + "/accounts/login/"
    username, password = site.extra["reader"]
    return {
        "authentication": {
            "method": "form",
            "parameters": {
                "loginPageUrl": login,
                "loginRequestUrl": login,
                # ZAP replaces the token's value with the one on the login page, wherever that value
                # appears in the body, so it must appear nowhere else: "token" would rename the field.
                "loginRequestBody": f"csrfmiddlewaretoken={CSRF_PLACEHOLDER}&username={{%username%}}"
                                    "&password={%password%}",
            },
            "verification": {"method": "response", "loggedInRegex": r"\QSigned in as\E",
                             "loggedOutRegex": r"\QSign in</a>\E"},
        },
        "sessionManagement": {"method": "cookie"},
        "users": [{"name": USER, "credentials": {"username": username, "password": password}}],
        # Signing out would end the user's session; a scan with a user leaves it out.
        "excludePaths": [re.escape(site.base + "/accounts/logout/") + ".*"],
    }


def plan(site, engine, auth, output, chrome, minutes=1):
    context = {"name": "docs", "urls": [site.base], "includePaths": [re.escape(site.base) + "(?:/.*)?"]}
    engines = ("spider", "spiderClient") if engine == "shared" else (engine,)
    jobs = [fixture_spider_job(e, site.base, native_ajax=False, chrome=chrome) for e in engines]
    for job in jobs:
        job["parameters"]["maxDuration"] = minutes
    if auth == "user":
        context.update(_django_user(site))
        for job in jobs:
            job["parameters"]["user"] = USER
    jobs.append({"type": "export", "parameters": {"type": "har", "source": "all", "context": "docs",
                                                   "fileName": str(output)}})
    return {"env": {"contexts": [context], "parameters": {"failOnError": True}}, "jobs": jobs}


def environment(site, auth):
    """Environment variables for ZAP: a bearer token, for a site that issues them."""
    if auth != "bearer":
        return {}
    token = site.extra["issue_token"]("api")
    return {"ZAP_AUTH_HEADER_VALUE": "Bearer " + token, "ZAP_AUTH_HEADER_SITE": "127.0.0.1"}


def open_site(framework, rotate):
    module, factory, _ = SITES[framework]
    return getattr(importlib.import_module(module), factory)(rotate=rotate)


def measure(installation, browser, framework, engine, auth, mode, chrome, rotate, keep=None, minutes=1):
    with open_site(framework, rotate) as site, TemporaryDirectory() as tmp:
        work = Path(tmp)
        capture = work / "framework.har"
        timeout = (2 if engine == "shared" else 1) * (60 * minutes + 110)
        with (work / "automation.log").open("wb") as log:
            stop, code = launch_fixture_plan(plan(site, engine, auth, capture, chrome, minutes), installation, browser,
                                             work, timeout, stdout=log, chrome=chrome, config=MODES[mode],
                                             env=environment(site, auth))
        row = {"framework": framework, "auth": auth, "engine": engine, "mode": mode,
               "browser": "chrome" if chrome else "firefox", "runner_stop": stop, "exit_code": code,
               "status": "incomplete"}
        if stop != "finished" or code != 0:
            return {**row, "reason": "runner_incomplete"}
        try:
            with capture.open("rb") as stream:
                har = decode_json(read_bytes(stream, MAX_HAR_BYTES), allow_bom=True)["log"]
            row.update(grade(har["entries"], site, site.arrivals(), site.routes))
        except EvidenceError as e:
            return {**row, "reason": str(e)}
        except (KeyError, OSError, TypeError, ValueError) as e:
            return {**row, "reason": "invalid_har: " + type(e).__name__}
        row["status"] = "measured"
        if keep is not None:
            keep.mkdir(parents=True, exist_ok=True)
            stem = f"{framework}-{auth}-{engine}-{mode}-{int(datetime.now().timestamp())}"
            (keep / (stem + ".har")).write_bytes(capture.read_bytes())
            (keep / (stem + ".arrivals.json")).write_text(json.dumps([a.__dict__ for a in site.arrivals()]))
            (keep / (stem + ".log")).write_bytes((work / "automation.log").read_bytes())
        return row


def summarize(rows):
    groups = {}
    for row in rows:
        if row["status"] == "measured":
            groups.setdefault((row["framework"], row["auth"], row["engine"], row["mode"]), []).append(row)
    summary = []
    for (framework, auth, engine, mode), runs in sorted(groups.items()):
        summary.append({
            "framework": framework, "auth": auth, "engine": engine, "mode": mode, "runs": len(runs),
            **{f"{field}_mean": round(mean(r[field] for r in runs), 1)
               for field in ("origin_gets", "repeated_gets", "reused_copies", "pages", "signed_in_pages",
                             "refused_forms")},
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
    parser.add_argument("browser", type=Path, help="installed Firefox executable, or Chrome with --chrome")
    parser.add_argument("--chrome", action="store_true")
    parser.add_argument("--frameworks", default=",".join(SITES))
    parser.add_argument("--auth", help="sign-in systems to run, of those each framework has (default: all)")
    parser.add_argument("--engines", default=",".join(ENGINES))
    parser.add_argument("--modes", default=",".join(MODES))
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--rotate", type=float, default=8.0, help="seconds between changes of the rotating page")
    parser.add_argument("--keep", type=Path, help="directory to keep each capture, arrival log and ZAP log in")
    parser.add_argument("--minutes", type=int, default=1, help="longest run of each spider")
    args = parser.parse_args()
    if os.environ.get("WIREZAP_LOOPBACK_NETNS") != os.readlink("/proc/self/ns/net"):
        parser.error("Run through tests/with_loopback_only.py.")
    frameworks, engines, modes = args.frameworks.split(","), args.engines.split(","), args.modes.split(",")
    auths = set(args.auth.split(",")) if args.auth else {a for f in SITES.values() for a in f[2]}
    if (not set(frameworks) <= set(SITES) or not set(engines) <= set(ENGINES) or not set(modes) <= set(MODES)
            or not auths <= {a for f in SITES.values() for a in f[2]} or args.repeats < 1):
        parser.error("Unknown framework, sign-in system, engine or mode.")
    rows = []
    for repeat in range(args.repeats):
        for framework in frameworks:
            for auth in (a for a in SITES[framework][2] if a in auths):
                for engine in engines:
                    for mode in modes:
                        row = measure(args.installation.resolve(), args.browser.resolve(), framework, engine, auth,
                                      mode, args.chrome, args.rotate, args.keep, args.minutes)
                        row["repeat"] = repeat + 1
                        rows.append(row)
                        print(json.dumps(row, sort_keys=True), flush=True)
    for line in summarize(rows):
        print(json.dumps({"summary": line}, sort_keys=True), flush=True)
    failed = [r for r in rows if r["status"] != "measured" or r["stale_copies"] or r["origin_mismatches"]]
    return int(bool(failed))


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminate_run)
    raise SystemExit(main())
