#!/usr/bin/env python3
"""Measure what the Adaptive Spider finds and sends when it runs pages in a browser.

Each arm crawls a fresh copy of the script-built shop (``fixture_wirezap_browser_site``) in a fresh
ZAP daemon and grades the crawl by what arrived at the shop:

* ``http-readOnly``: the Adaptive Spider without a browser (the default), read-only.
* ``browser-readOnly``: with its browser source (Chrome or Chromium), read-only (the default).
* ``browser-readAndChange``: with its browser source, sending changes.

A row records the cases found, every request that must never be sent, the long polls the shop
answered, the browser's counters from the spider's own scan state, and the hosts of every message in
the session (nothing outside the shop). The process exits 1 if a browser arm found fewer cases than ``--min-found`` or sent anything
it must never send.
"""

import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

from fixture_wirezap_browser_site import FOUND, browser_shop, grade  # noqa: E402
from live_wirezap_spider_discovery import run_adaptive  # noqa: E402

RECORD = "browser_crawl"
ARMS = {
    "http-readOnly": (False, "readOnly"),
    "browser-readOnly": (True, "readOnly"),
    "browser-readAndChange": (True, "readAndChange"),
}
BROWSER_COUNTERS = ("browserPages", "browserEvents", "browserRoutes", "browserAnswered", "browserFetched",
                    "browserRefused", "browserOutOfScope", "browserBlocked", "browserNavigations",
                    "browserMillis", "browserStopped")


def measure(installation, browser_path, arm, *, minutes=2, seed=7, keep=None, hold=20.0):
    browser, mode = ARMS[arm]
    with browser_shop(hold=hold) as site, TemporaryDirectory() as tmp:
        work = Path(tmp)
        started = time.monotonic()
        # The lab may run as root or in a container, where Chrome has no sandbox: the crawl is measured here.
        config = ["adaptiveSpider.browser.byDefault=true", f"adaptiveSpider.browser.path={browser_path}",
                  "adaptiveSpider.browser.allowNoSandbox=true"] if browser else []
        with (work / "zap.log").open("wb") as log:
            result = run_adaptive(installation, work, site.base + "/", [re.escape(site.base) + r"(?:/.*)?"],
                                  har_bases=[site.base + "/"], minutes=minutes, seed=seed, stdout=log,
                                  action_mode=mode, config=config)
        arrivals = site.arrivals()
        state = result["views"].get("scanState", {}) if isinstance(result["views"], dict) else {}
        graded = grade(arrivals, read_only=mode == "readOnly")
        hosts = result.get("all_hosts", {})
        origin = site.base.split("//", 1)[1]
        row = {
            "record": RECORD, "arm": arm, "browser": "chrome" if browser else "none", "action_mode": mode,
            "seed": seed, "hold_seconds": hold,
            "minutes": minutes, "runner_stop": result["runner_stop"], "exit_code": result["exit_code"],
            "elapsed_seconds": round(time.monotonic() - started), "requests": len(arrivals),
            "spider_requests": state.get("requests"), "states": state.get("states"),
            **{k: state.get(k) for k in BROWSER_COUNTERS},
            **graded,
            "other_hosts": sorted(h for h in hosts if h and h != origin),
            "arrivals": dict(sorted(Counter(f"{a.method} {a.path}" for a in arrivals).items())),
            "gaps": [g for g in result["views"].get("gaps", []) if isinstance(g, dict)
                     and "browser" in str(g.get("reason", "")).lower()][:20],
        }
        row["status"] = "measured" if result["runner_stop"] == "finished" else "incomplete"
        if keep is not None:
            keep.mkdir(parents=True, exist_ok=True)
            (keep / f"{arm}-{seed}.zap.log").write_bytes((work / "zap.log").read_bytes())
        return row


def check(rows, min_found):
    """Problems with the browser arms: too few cases found, or anything sent that never must be."""
    problems = []
    for row in rows:
        if row["status"] != "measured":
            problems.append(f"{row['arm']}: the run did not finish ({row['runner_stop']})")
            continue
        if row["forbidden_count"]:
            sent = [case for case, n in row["forbidden"].items() if n]
            problems.append(f"{row['arm']}: sent what it must never send: {', '.join(sent)}")
        if row["other_hosts"]:
            problems.append(f"{row['arm']}: messages to other hosts: {', '.join(row['other_hosts'])}")
        if row["browser"] != "none" and row["found_count"] < min_found:
            problems.append(f"{row['arm']}: found {row['found_count']} of {len(FOUND)} (at least {min_found})")
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("installation", type=Path)
    parser.add_argument("browser", type=Path, help="the Chrome or Chromium executable")
    parser.add_argument("--arm", choices=sorted(ARMS), action="append", help="arms to run (default all)")
    parser.add_argument("--repeats", type=int, default=1, choices=range(1, 11), metavar="1-10")
    parser.add_argument("--minutes", type=int, default=2, choices=range(1, 11), metavar="1-10")
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--hold", type=float, default=20.0, help="seconds the shop holds each long poll")
    parser.add_argument("--min-found", type=int, default=len(FOUND),
                        help=f"cases a browser arm must find (default all {len(FOUND)})")
    parser.add_argument("--output", type=Path, help="append each row to this JSON lines file")
    parser.add_argument("--keep", type=Path, help="directory to keep each run's ZAP log in")
    args = parser.parse_args()
    rows = []
    for _ in range(args.repeats):
        for arm in args.arm or list(ARMS):
            row = measure(args.installation, args.browser, arm, minutes=args.minutes, seed=args.seed,
                          keep=args.keep, hold=args.hold)
            rows.append(row)
            print(json.dumps({k: v for k, v in row.items() if k != "arrivals"}, sort_keys=True), flush=True)
            if args.output:
                with args.output.open("a", encoding="utf-8") as out:
                    out.write(json.dumps(row, sort_keys=True) + "\n")
    problems = check(rows, args.min_found)
    for problem in problems:
        print("PROBLEM:", problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
