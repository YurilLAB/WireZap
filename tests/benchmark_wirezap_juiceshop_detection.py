#!/usr/bin/env python3
"""Crawl OWASP Juice Shop with one spider, actively scan what it found, and grade what the scan could reach.

    benchmark_wirezap_juiceshop_detection.py <installation> --upstream http://127.0.0.1:3000
        [--engine spiderAdaptive|spider] [--browser /path/to/chrome] [--action-mode readOnly]
        [--crawl-minutes 3] [--scan-minutes 15] [--threads 4] [--seed N] [--label TEXT] [--output rows.jsonl]

Juice Shop is an Angular application: its pages are built by scripts from a REST API, so what a crawl gives
the scanner depends on whether it runs those scripts. Each spider crawls a fresh Juice Shop as the guest in a
fresh daemon, then the same active scan follows (the default policy, over the context, ``--threads`` threads,
a ``--scan-minutes`` cap). Only the crawl differs. With ``--browser`` the Adaptive Spider runs pages in that
Chrome or Chromium (its browser source).

A row records the API endpoints the crawl reached (``/rest/...``, ``/api/...``), the alerts by name, and the
known server-side flaws the scan found (``TARGETS``): above all the SQL injection in the product search,
``/rest/products/search?q=``, which the page asks for only from its script.
"""

import argparse
import json
import re
import sys
import time
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

import benchmark_wirezap_real_apps as real
from live_wirezap_spider_discovery import (ADAPTIVE_DONE, ADAPTIVE_ENGINE, ZapApiError, _stop_daemon,
                                           configure_context, launch_daemon, unwrap, wait_for_api)

RECORD = "juiceshop_detection"
ENGINES = ("spider", ADAPTIVE_ENGINE)

# Known flaws a default active scan can find, by the path the alert is on and the alert names that count.
API_PATH = re.compile(r"/(?:rest|api)(?:/|$)")


def api_endpoints(exchanges):
    """The distinct API endpoints a crawl reached (``/rest/...``, ``/api/...``), numbers made ``{n}``: a
    script-built application's data, which only a crawl that runs its scripts asks for."""
    return sorted({e.method + " " + re.sub(r"/[0-9]+(?=/|$)", "/{n}", e.path)
                   for e in exchanges if e.status < 400 and API_PATH.match(e.path)})


TARGETS = {
    "sqli-product-search": ("/rest/products/search", ("SQL Injection",)),
}


def grade_alerts(alerts, base):
    """Alerts by name, the targets found, and the API paths with a medium or high alert."""
    by_name = Counter()
    on_path = {}
    risky_api = set()
    for a in alerts:
        name = a.get("alert") or a.get("name") or ""
        risk = a.get("risk", "?")
        by_name[f"{risk}: {name}"] += 1
        url = a.get("url", "")
        if not url.startswith(base):
            continue
        path = urlsplit(url).path
        on_path.setdefault(path, set()).add(name)
        if risk in ("High", "Medium") and re.match(r"/(?:rest|api)(?:/|$)", path):
            risky_api.add(re.sub(r"/[0-9]+(?=/|$)", "/{n}", path))
    found = {target: any(name.startswith(want) for name in on_path.get(path, ()) for want in wanted)
             for target, (path, wanted) in TARGETS.items()}
    return {"alerts": len(alerts), "alerts_by_name": dict(sorted(by_name.items())),
            "detected": sorted(t for t, ok in found.items() if ok),
            "missed": sorted(t for t, ok in found.items() if not ok),
            "api_paths_alerted": sorted(risky_api)}


def _wait(api, component, scan, deadline, done):
    while time.monotonic() < deadline:
        state = unwrap(api.call(component, "view", "scanState" if component == "adaptiveSpider" else "status",
                                scanId=scan))
        if done(state):
            return True
        time.sleep(2)
    return False


def measure(installation, upstream, *, engine, action_mode=None, browser=None, crawl_minutes=3,
            scan_minutes=15, threads=4, seed=None, proxy_port=0, label=""):
    if engine not in ENGINES:
        raise ValueError("Unknown engine")
    with real.LoggingProxy(upstream, port=proxy_port) as proxy, TemporaryDirectory() as tmp:
        base = proxy.base
        work = Path(tmp)
        config = [f"scanner.threadPerHost={threads}", f"scanner.maxScanDurationInMins={scan_minutes}",
                  f"spider.maxDuration={crawl_minutes}", "scanner.pluginHeader=true"]
        if browser:
            # A container may give Chrome no sandbox: the scan's detection is measured here.
            config += ["adaptiveSpider.browser.byDefault=true", f"adaptiveSpider.browser.path={browser}",
                       "adaptiveSpider.browser.allowNoSandbox=true"]
        row = {"record": RECORD, "label": label, "engine": engine, "action_mode": action_mode,
               "browser": "chrome" if browser else "none", "seed": seed, "crawl_minutes": crawl_minutes,
               "scan_minutes": scan_minutes, "threads": threads}
        started = time.monotonic()
        with (work / "zap.out").open("wb") as out:
            process, api = launch_daemon(installation, work, stdout=out, config=config)
            try:
                if not wait_for_api(api, process, time.monotonic() + 180):
                    return {**row, "status": "incomplete", "reason": "api_unavailable"}
                context = configure_context(api, "juice", [re.escape(base) + r"(?:/.*)?"])
                start = base + "/"
                crawl_deadline = time.monotonic() + 60 * crawl_minutes + 120
                if engine == ADAPTIVE_ENGINE:
                    params = {"url": start, "contextName": "juice", "maxDuration": str(crawl_minutes),
                              "actionMode": action_mode or "readOnly"}
                    if seed is not None:
                        params["seed"] = str(seed)
                    if browser:
                        params["browser"] = "true"
                    crawl = str(unwrap(api.call("adaptiveSpider", "action", "scan", **params), "scan"))
                    crawled = _wait(api, "adaptiveSpider", crawl, crawl_deadline,
                                    lambda s: isinstance(s, dict) and s.get("state") in ADAPTIVE_DONE)
                    state = unwrap(api.call("adaptiveSpider", "view", "scanState", scanId=crawl))
                    row["adaptive_scan_state"] = state
                else:
                    crawl = str(unwrap(api.call("spider", "action", "scan", url=start, recurse="true",
                                                contextName="juice"), "scan"))
                    crawled = _wait(api, "spider", crawl, crawl_deadline, lambda s: int(s) >= 100)
                crawl_log = list(proxy.log())
                crawl_seconds = round(time.monotonic() - started)
                scan = str(unwrap(api.call("ascan", "action", "scan", url=start, recurse="true",
                                           contextId=context), "scan"))
                scanned = _wait(api, "ascan", scan, time.monotonic() + 60 * scan_minutes + 180,
                                lambda s: int(s) >= 100)
                alerts = unwrap(api.call("alert", "view", "alerts", baseurl=base, start="0", count="100000"),
                                "alerts")
                status = "measured" if crawled and scanned else "incomplete"
            except (OSError, ZapApiError, ValueError, KeyError, IndexError) as error:
                print(f"juice shop detection: {error}", file=sys.stderr)
                return {**row, "status": "incomplete", "reason": repr(error)[:300],
                        "exit_code": _stop_daemon(process, api)}
            code = _stop_daemon(process, api)
        log = proxy.log()
        return {**row, "status": status, "exit_code": code, "crawl_requests": len(crawl_log),
                "crawl_seconds": crawl_seconds, "scan_requests": len(log) - len(crawl_log),
                "elapsed_seconds": round(time.monotonic() - started),
                "api_endpoints": api_endpoints(crawl_log),
                "crawl_forbidden": real.grade(real.JUICE_SHOP, crawl_log, ["/"])["forbidden"],
                **grade_alerts(alerts, base)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("installation", type=Path)
    parser.add_argument("--upstream", required=True)
    parser.add_argument("--proxy-port", type=int, default=0)
    parser.add_argument("--engine", choices=ENGINES, default=ADAPTIVE_ENGINE)
    parser.add_argument("--action-mode", choices=("readAndChange", "readOnly"))
    parser.add_argument("--browser", help="Chrome or Chromium: the Adaptive Spider runs pages in it")
    parser.add_argument("--crawl-minutes", type=int, choices=range(1, 31), default=3, metavar="1-30")
    parser.add_argument("--scan-minutes", type=int, choices=range(1, 121), default=15, metavar="1-120")
    parser.add_argument("--threads", type=int, choices=range(1, 21), default=4, metavar="1-20")
    parser.add_argument("--seed", type=int)
    parser.add_argument("--label", default="")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    if (args.action_mode or args.browser) and args.engine != ADAPTIVE_ENGINE:
        parser.error("--action-mode and --browser apply to the Adaptive Spider only")
    row = measure(args.installation.resolve(), args.upstream, engine=args.engine, action_mode=args.action_mode,
                  browser=args.browser, crawl_minutes=args.crawl_minutes,
                  scan_minutes=args.scan_minutes, threads=args.threads, seed=args.seed,
                  proxy_port=args.proxy_port, label=args.label)
    line = json.dumps(row, sort_keys=True)
    print(line, flush=True)
    if args.output is not None:
        with args.output.open("a", encoding="utf-8") as out:
            out.write(line + "\n")
    return 0 if row["status"] == "measured" else 1


if __name__ == "__main__":
    raise SystemExit(main())
