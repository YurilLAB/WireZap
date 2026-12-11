#!/usr/bin/env python3
"""Crawl DVWA with one spider, actively scan what it found, and grade the alerts by vulnerable module.

    benchmark_wirezap_dvwa_detection.py <installation> --upstream http://127.0.0.1:18081 [--proxy-port 18091]
        [--engine spiderAdaptive|spider] [--action-mode readAndChange|readOnly] [--authorise CLASSES]
        [--crawl-minutes 3] [--scan-minutes 20] [--threads 4] [--seed N] [--config KEY=VALUE ...] [--label TEXT]
        [--output rows.jsonl]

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

With ``--authorise CLASSES`` (Adaptive Spider only) the requests the crawl found and did not send because of
their risk class are sent once after it, for the risk classes named (for example ``CHANGE,SIGN_IN``), through
``adaptiveSpider/action/sendObserved``, before the scan starts: the scanner can then test them. The row records
how many were observed (``observed``) and sent (``authorised_sent``), and the requests that took
(``authorised_requests``, the fresh form pages included). Every Adaptive Spider row lists its observed requests
(``observed_requests``: class, method, path and query, and the outcome of an authorised send).

``--config KEY=VALUE`` (repeatable) passes more ``-config`` options to the daemon, for example
``wirezap.ascan.stateDestroyingLast=false`` to scan in the recorded order; the row lists them (``config``).

So that scans of different crawls can be compared, each row also records how far the scan got: every rule's
status, time, requests and alerts as the scanner reports them (``scan_rules``), the rules the scan did not
finish (``scan_unfinished``), the requests DVWA received from each rule (``scan_requests_by_rule``, from
``X-ZAP-Scan-ID``), those DVWA answered with its sign-in page (``scan_signed_out``: sent without a live session)
and how many URLs the Sites tree held when the scan started from it (``site_urls``), and how many parameter names
WireZap probed and then attacked (``name_probes``), and how many alerts WireZap's alert precision checks
dropped, by rule (``precision_drops``). ``zap_version`` names the
ZAP or WireZap that ran, so stock ZAP can be measured the same way.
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


def signed_out(exchange):
    """Whether DVWA sent the sign-in page instead of the page asked for (a redirect to login.php)."""
    return 300 <= exchange.status < 400 and exchange.location.split("?")[0].endswith("login.php") \
        and not exchange.path.endswith(("login.php", "logout.php"))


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


def _path_and_query(url):
    parts = urlsplit(url)
    return parts.path + ("?" + parts.query if parts.query else "")


NAME_PROBES = "stats.wirezap.ascan.paramNames"
PRECISION_DROPS = "stats.wirezap.alerts.precision."


def scan_rules(progress):
    """The rules of an ``ascan/view/scanProgress`` answer: ``[id, name, status, millis, requests, alerts]``."""
    rules = []
    items = progress if isinstance(progress, list) else []
    for host in items:
        if not isinstance(host, dict):
            continue
        for entry in host.get("HostProcess", []):
            plugin = entry.get("Plugin") if isinstance(entry, dict) else None
            if not isinstance(plugin, list) or len(plugin) < 7:
                continue
            name, rule_id, _quality, state, millis, requests, alerts = plugin[:7]
            rules.append([str(rule_id), str(name), str(state), _int(millis), _int(requests), _int(alerts)])
    return rules


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def unfinished(rules):
    """The ids of rules the scan skipped, stopped or never started (anything but Complete)."""
    return [rule[0] for rule in rules if rule[2] != "Complete"]


def _wait(api, component, scan, deadline, done):
    while time.monotonic() < deadline:
        state = unwrap(api.call(component, "view", "scanState" if component == "adaptiveSpider" else "status",
                                scanId=scan))
        if done(state):
            return True
        time.sleep(2)
    return False


def config_option(value):
    """A ``KEY=VALUE`` option for the daemon's ``-config``."""
    key, sep, _ = value.partition("=")
    if not sep or not key.strip() or any(c.isspace() for c in key):
        raise argparse.ArgumentTypeError(f"not KEY=VALUE: {value!r}")
    return value


def measure(installation, upstream, *, engine, action_mode=None, crawl_minutes=3, scan_minutes=20, threads=4,
            seed=None, proxy_port=0, label="", authorise=None, extra_config=()):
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
                  f"spider.maxDuration={crawl_minutes}", "scanner.pluginHeader=true", *extra_config]
        row = {"record": RECORD, "label": label, "engine": engine, "action_mode": action_mode, "seed": seed,
               "crawl_minutes": crawl_minutes, "scan_minutes": scan_minutes, "threads": threads,
               "authorise": authorise, "config": list(extra_config),
               "reference": len(reference["signed_in"])}
        started = time.monotonic()
        with (work / "zap.out").open("wb") as out:
            process, api = launch_daemon(installation, work, stdout=out, config=config)
            try:
                if not wait_for_api(api, process, time.monotonic() + 180):
                    return {**row, "status": "incomplete", "reason": "api_unavailable"}
                row["zap_version"] = unwrap(api.call("core", "view", "version"), "version")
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
                observed = sent = None
                if engine == ADAPTIVE_ENGINE:
                    surface = unwrap(api.call("adaptiveSpider", "view", "attackSurface", scanId=crawl),
                                     "attackSurface")
                    observed = sum(1 for item in surface if item.get("state") == "observed")
                if authorise:
                    outcomes = unwrap(api.call("adaptiveSpider", "action", "sendObserved", scanId=crawl,
                                               classes=authorise), "sendObserved")
                    sent = sum(1 for item in outcomes if str(item.get("sent")).lower() == "true")
                    # The Sites tree gets the messages on the event thread: let it catch up.
                    time.sleep(2)
                observed_requests = None
                if engine == ADAPTIVE_ENGINE:
                    surface = unwrap(api.call("adaptiveSpider", "view", "attackSurface", scanId=crawl),
                                     "attackSurface")
                    observed_requests = [
                        [item.get("riskClass"), item.get("method"), _path_and_query(item.get("url", "")),
                         item.get("authorisation") or ""]
                        for item in surface if "observedId" in item]
                before_scan = len(proxy.log())
                urls = unwrap(api.call("core", "view", "urls", baseurl=base), "urls")
                scan = str(unwrap(api.call("ascan", "action", "scanAsUser", url=base + "/", contextId=context,
                                           userId=user, recurse="true"), "scanAsUser"))
                scanned = _wait(api, "ascan", scan, time.monotonic() + 60 * scan_minutes + 180,
                                lambda s: int(s) >= 100)
                rules = scan_rules(unwrap(api.call("ascan", "view", "scanProgress", scanId=scan),
                                          "scanProgress"))
                alerts = unwrap(api.call("alert", "view", "alerts", baseurl=base, start="0", count="100000"),
                                "alerts")
                sites = unwrap(api.call("core", "view", "sites"), "sites")
                # WireZap's probes of parameter names: names probed and names attacked.
                name_probes = unwrap(api.call("stats", "view", "stats", keyPrefix=NAME_PROBES), "stats")
                precision_drops = unwrap(api.call("stats", "view", "stats", keyPrefix=PRECISION_DROPS), "stats")
                status = "measured" if crawled and scanned else "incomplete"
            except (OSError, ZapApiError, ValueError, KeyError, IndexError) as error:
                print(f"dvwa detection: {error}", file=sys.stderr)
                return {**row, "status": "incomplete", "reason": repr(error)[:300],
                        "exit_code": _stop_daemon(process, api)}
            code = _stop_daemon(process, api)
        log = proxy.log()
        scan_log = log[before_scan:]
        return {**row, "status": status, "exit_code": code, "crawl_requests": crawl_requests,
                "observed": observed, "authorised_sent": sent, "authorised_requests": before_scan - crawl_requests,
                "observed_requests": observed_requests,
                "crawl_seconds": crawl_seconds, "scan_requests": len(scan_log),
                "elapsed_seconds": round(time.monotonic() - started),
                "crawl_paths_ok": len({e.path for e in log[:crawl_requests] if e.status == 200}),
                "sites": sites, "host_nodes": sum(1 for s in sites if s.rstrip("/") == base),
                "site_urls": len(urls) if isinstance(urls, list) else None, "scan_rules": rules,
                "name_probes": name_probes if isinstance(name_probes, dict) else {},
                "precision_drops": precision_drops if isinstance(precision_drops, dict) else {},
                "scan_unfinished": unfinished(rules),
                "scan_requests_by_rule": dict(sorted(Counter(e.scan_id or "none" for e in scan_log).items())),
                # Rule requests DVWA answered with its sign-in page: they went without a live session, so the
                # rule judged a signed-out page.
                "scan_signed_out": dict(sorted(Counter(e.scan_id or "none" for e in scan_log
                                                       if signed_out(e)).items())),
                **grade_alerts(alerts, base)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("installation", type=Path)
    parser.add_argument("--upstream", required=True)
    parser.add_argument("--proxy-port", type=int, default=0)
    parser.add_argument("--engine", choices=ENGINES, default=ADAPTIVE_ENGINE)
    parser.add_argument("--action-mode", choices=("readAndChange", "readOnly"))
    parser.add_argument("--authorise", metavar="CLASSES",
                        help="after the crawl, send its observed requests of these risk classes (comma-separated)")
    parser.add_argument("--crawl-minutes", type=int, choices=range(1, 31), default=3, metavar="1-30")
    parser.add_argument("--scan-minutes", type=int, choices=range(1, 121), default=20, metavar="1-120")
    parser.add_argument("--threads", type=int, choices=range(1, 21), default=4, metavar="1-20")
    parser.add_argument("--seed", type=int)
    parser.add_argument("--config", type=config_option, action="append", default=[], metavar="KEY=VALUE")
    parser.add_argument("--label", default="")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    if args.action_mode and args.engine != ADAPTIVE_ENGINE:
        parser.error("--action-mode applies to the Adaptive Spider only")
    if args.authorise and args.engine != ADAPTIVE_ENGINE:
        parser.error("--authorise applies to the Adaptive Spider only")
    row = measure(args.installation.resolve(), args.upstream, engine=args.engine, action_mode=args.action_mode,
                  crawl_minutes=args.crawl_minutes, scan_minutes=args.scan_minutes, threads=args.threads,
                  seed=args.seed, proxy_port=args.proxy_port, label=args.label, authorise=args.authorise,
                  extra_config=args.config)
    line = json.dumps(row, sort_keys=True)
    print(line, flush=True)
    if args.output is not None:
        with args.output.open("a", encoding="utf-8") as out:
            out.write(line + "\n")
    return 0 if row["status"] == "measured" else 1


if __name__ == "__main__":
    sys.exit(main())
