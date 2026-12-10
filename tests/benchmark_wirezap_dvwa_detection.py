#!/usr/bin/env python3
"""Crawl DVWA with one spider, actively scan what it found, and grade the alerts by vulnerable module.

    benchmark_wirezap_dvwa_detection.py <installation> --upstream http://127.0.0.1:18081 [--proxy-port 18091]
        [--engine spiderAdaptive|spider] [--action-mode readAndChange|readOnly] [--crawl-minutes 3]
        [--scan-minutes 20] [--threads 4] [--seed N] [--label TEXT] [--output rows.jsonl]

Both spiders run in a fresh daemon through the API, signed in as DVWA's admin, and the same active scan
follows: the default policy, as the admin, over the context, with ``--threads`` threads and a ``--scan-minutes``
cap. Only the crawl differs, so the difference in alerts is what each crawl gave the scanner.

What is held fixed:

- DVWA's security level is ``low`` and PHPIDS is off for every request: the logging proxy pins both cookies,
  so a crawl that submits the security page does not change what the scan meets.
- The context leaves out the pages that would end or break the session for either spider and the scan:
  sign-out, the database reset, the sign-in page, the security page and the CSRF page (its form changes the
  admin password, and a scan of it changes the password to attack strings).

Each row records, per DVWA module, the alerts raised on its pages, and whether an injection alert of the kind
the module is about was raised (``DETECTABLE``). The Sites tree's top nodes are recorded too: DVWA's host must
be there once.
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

RECORD = "dvwa_detection"
ENGINES = ("spider", ADAPTIVE_ENGINE)

# DVWA's modules a default ZAP scan can find at the low level, with the alert names that count as finding
# them. The others (DOM XSS, uploads, CSP, weak session ids, JavaScript, captcha) need a browser or a human.
DETECTABLE = {
    "/vulnerabilities/sqli/": ("SQL Injection",),
    "/vulnerabilities/sqli_blind/": ("SQL Injection",),
    "/vulnerabilities/xss_r/": ("Cross Site Scripting (Reflected)",),
    "/vulnerabilities/xss_s/": ("Cross Site Scripting (Persistent)", "Cross Site Scripting (Reflected)"),
    "/vulnerabilities/exec/": ("Remote OS Command Injection",),
    "/vulnerabilities/fi/": ("Path Traversal", "Remote File Inclusion"),
    "/vulnerabilities/brute/": ("SQL Injection",),
}

EXCLUDED = (r"/logout\.php", r"/setup\.php", r"/login\.php", r"/security\.php", r"/vulnerabilities/csrf/")


def module_of(path):
    """The DVWA module a path belongs to (/vulnerabilities/sqli/), or None."""
    m = re.match(r"(/vulnerabilities/[^/]+/)", path)
    return m.group(1) if m else None


def grade_alerts(alerts, base):
    """Alerts by name, and per module the alert names raised on its pages and whether it was found."""
    by_name = Counter()
    per_module = {}
    for a in alerts:
        name = a.get("alert") or a.get("name") or ""
        by_name[f"{a.get('risk', '?')}: {name}"] += 1
        url = a.get("url", "")
        path = urlsplit(url).path if url.startswith(base) else None
        module = module_of(path) if path else None
        if module:
            per_module.setdefault(module, set()).add(name)
    found = {m: any(any(name.startswith(want) for want in wanted) for name in per_module.get(m, ()))
             for m, wanted in DETECTABLE.items()}
    return {"alerts": len(alerts), "alerts_by_name": dict(sorted(by_name.items())),
            "modules_alerted": {m: sorted(n) for m, n in sorted(per_module.items())},
            "detected": sorted(m for m, ok in found.items() if ok),
            "missed": sorted(m for m, ok in found.items() if not ok),
            "detected_count": sum(found.values()), "detectable": len(DETECTABLE)}


def _wait(api, component, scan, deadline, done):
    while time.monotonic() < deadline:
        state = unwrap(api.call(component, "view", "scanState" if component == "adaptiveSpider" else "status",
                                scanId=scan))
        if done(state):
            return True
        time.sleep(2)
    return False


def measure(installation, upstream, *, engine, action_mode=None, crawl_minutes=3, scan_minutes=20, threads=4,
            seed=None, proxy_port=0, label=""):
    if engine not in ENGINES:
        raise ValueError("Unknown engine")
    password = real.DVWA.admin["password"]
    with real.LoggingProxy(upstream, port=proxy_port, pin_cookies={"security": "low", "phpids": "off"}) as proxy, \
            TemporaryDirectory() as tmp:
        base = proxy.base
        reference = real.dvwa_setup(base, password)
        proxy.clear()
        work = Path(tmp)
        config = [f"scanner.threadPerHost={threads}", f"scanner.maxScanDurationInMins={scan_minutes}",
                  f"spider.maxDuration={crawl_minutes}", "scanner.pluginHeader=true"]
        row = {"record": RECORD, "label": label, "engine": engine, "action_mode": action_mode, "seed": seed,
               "crawl_minutes": crawl_minutes, "scan_minutes": scan_minutes, "threads": threads,
               "reference": len(reference["signed_in"])}
        started = time.monotonic()
        with (work / "zap.out").open("wb") as out:
            process, api = launch_daemon(installation, work, stdout=out, config=config)
            try:
                if not wait_for_api(api, process, time.monotonic() + 180):
                    return {**row, "status": "incomplete", "reason": "api_unavailable"}
                auth = real._authentication(real.DVWA, base)
                context = configure_context(
                    api, "dvwa", [re.escape(base) + r"(?:/.*)?"],
                    exclude=[re.escape(base) + path + r".*" for path in EXCLUDED], authentication=auth,
                    users=[{"name": "admin", "credentials": {"username": "admin", "password": password}}])
                user = str(unwrap(api.call("users", "view", "usersList", contextId=context))[0]["id"])
                start = base + real.DVWA.start
                crawl_deadline = time.monotonic() + 60 * crawl_minutes + 120
                if engine == ADAPTIVE_ENGINE:
                    params = {"url": start, "contextName": "dvwa", "guest": "false", "userNames": "admin",
                              "maxDuration": str(crawl_minutes), "actionMode": action_mode or "readAndChange"}
                    if seed is not None:
                        params["seed"] = str(seed)
                    crawl = str(unwrap(api.call("adaptiveSpider", "action", "scan", **params), "scan"))
                    crawled = _wait(api, "adaptiveSpider", crawl, crawl_deadline,
                                    lambda s: isinstance(s, dict) and s.get("state") in ADAPTIVE_DONE)
                else:
                    crawl = str(unwrap(api.call("spider", "action", "scanAsUser", contextId=context, userId=user,
                                                url=start, recurse="true"), "scanAsUser"))
                    crawled = _wait(api, "spider", crawl, crawl_deadline, lambda s: int(s) >= 100)
                crawl_requests = len(proxy.log())
                crawl_seconds = round(time.monotonic() - started)
                scan = str(unwrap(api.call("ascan", "action", "scanAsUser", url=base + "/", contextId=context,
                                           userId=user, recurse="true"), "scanAsUser"))
                scanned = _wait(api, "ascan", scan, time.monotonic() + 60 * scan_minutes + 180,
                                lambda s: int(s) >= 100)
                alerts = unwrap(api.call("alert", "view", "alerts", baseurl=base, start="0", count="100000"),
                                "alerts")
                sites = unwrap(api.call("core", "view", "sites"), "sites")
                status = "measured" if crawled and scanned else "incomplete"
            except (OSError, ZapApiError, ValueError, KeyError, IndexError) as error:
                print(f"dvwa detection: {error}", file=sys.stderr)
                return {**row, "status": "incomplete", "reason": repr(error)[:300],
                        "exit_code": _stop_daemon(process, api)}
            code = _stop_daemon(process, api)
        log = proxy.log()
        scan_log = log[crawl_requests:]
        return {**row, "status": status, "exit_code": code, "crawl_requests": crawl_requests,
                "crawl_seconds": crawl_seconds, "scan_requests": len(scan_log),
                "elapsed_seconds": round(time.monotonic() - started),
                "crawl_paths_ok": len({e.path for e in log[:crawl_requests] if e.status == 200}),
                "sites": sites, "host_nodes": sum(1 for s in sites if s.rstrip("/") == base),
                **grade_alerts(alerts, base)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("installation", type=Path)
    parser.add_argument("--upstream", required=True)
    parser.add_argument("--proxy-port", type=int, default=0)
    parser.add_argument("--engine", choices=ENGINES, default=ADAPTIVE_ENGINE)
    parser.add_argument("--action-mode", choices=("readAndChange", "readOnly"))
    parser.add_argument("--crawl-minutes", type=int, choices=range(1, 31), default=3, metavar="1-30")
    parser.add_argument("--scan-minutes", type=int, choices=range(1, 121), default=20, metavar="1-120")
    parser.add_argument("--threads", type=int, choices=range(1, 21), default=4, metavar="1-20")
    parser.add_argument("--seed", type=int)
    parser.add_argument("--label", default="")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    if args.action_mode and args.engine != ADAPTIVE_ENGINE:
        parser.error("--action-mode applies to the Adaptive Spider only")
    row = measure(args.installation.resolve(), args.upstream, engine=args.engine, action_mode=args.action_mode,
                  crawl_minutes=args.crawl_minutes, scan_minutes=args.scan_minutes, threads=args.threads,
                  seed=args.seed, proxy_port=args.proxy_port, label=args.label)
    line = json.dumps(row, sort_keys=True)
    print(line, flush=True)
    if args.output is not None:
        with args.output.open("a", encoding="utf-8") as out:
            out.write(line + "\n")
    return 0 if row["status"] == "measured" else 1


if __name__ == "__main__":
    sys.exit(main())
