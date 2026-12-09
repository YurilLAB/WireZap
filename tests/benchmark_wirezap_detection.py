"""Measure vulnerability detection with crawl response reuse off, on by default and on for every response.

Runs the packaged spiders, the passive scan and an active scan of four rules
against ``fixture_wirezap_detection``, then compares the reported alerts with
the seeded issues: a true positive names a seeded issue, a false positive names
a scored rule anywhere else, and a miss is a seeded issue nobody reported.

Run it in a loopback-only namespace::

    unshare --net -- python3 tests/with_loopback_only.py --inside "$(readlink /proc/self/ns/net)" \\
        python3 tests/benchmark_wirezap_detection.py <package> <chrome> --chrome
"""

import argparse
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import time
from urllib.parse import urlsplit

from evidence_wirezap_site_pair import reused_copy
from fixture_wirezap_detection import ACTIVE, EXPECTED, PASSIVE, PTK_ACTIVE_RULE, PTK_RULES, detection_site
from live_wirezap_spider_discovery import fixture_spider_job, har_headers, launch_fixture_plan
from tools.wirezap.har import MAX_HAR_BYTES
from tools.wirezap.json_input import decode_json, read_bytes

MODES = {
    "off": ("wirezap.crawl.reuse.maxAge=0",),
    "default": (),
    "uncacheable": ("wirezap.crawl.reuse.uncacheable=true",),
}
CATEGORIES = {"passive": PASSIVE, "active": ACTIVE, "ptk": {"ptk": "browser-side analysis"}}
SESSION_HAR = "session.har"


def plan(site, output, chrome, client=True, spider_minutes=1, active_minutes=6):
    context = {"name": "docs", "urls": [site.base], "includePaths": [site.base.replace(".", r"\.") + "(?:/.*)?"]}
    engines = ("spider", "spiderClient") if client else ("spider",)
    jobs = [fixture_spider_job(e, site.base, native_ajax=False, chrome=chrome) for e in engines]
    for job in jobs:
        job["parameters"]["maxDuration"] = spider_minutes
    # PTK's own rule runs its browser engines in the active scan, as in a packaged full scan.
    rules = [{"id": rule, "strength": "medium", "threshold": "medium"} for rule in sorted(ACTIVE)]
    if client:
        rules.append({"id": PTK_ACTIVE_RULE, "strength": "medium", "threshold": "medium"})
    jobs += [
        {"type": "passiveScan-wait", "parameters": {"maxDuration": 3}},
        {"type": "activeScan", "parameters": {"context": "docs", "maxScanDurationInMins": active_minutes},
         "policyDefinition": {"defaultStrength": "medium", "defaultThreshold": "off", "rules": rules}},
        {"type": "passiveScan-wait", "parameters": {"maxDuration": 3}},
        # The session's exchanges show how many responses the spiders were given from the inventory.
        {"type": "export", "parameters": {"type": "har", "source": "all", "context": "docs",
                                          "fileName": str(output.parent / SESSION_HAR)}},
        {"type": "report", "parameters": {"template": "traditional-json", "reportDir": str(output.parent),
                                          "reportFile": output.stem}},
    ]
    return {"env": {"contexts": [context], "parameters": {"failOnError": True}}, "jobs": jobs}


def _key(alert_rule, uri, param, base):
    url = urlsplit(uri)
    if (url.scheme, url.netloc) != (urlsplit(base).scheme, urlsplit(base).netloc):
        return None
    path = url.path or "/"
    if alert_rule in PASSIVE:
        return alert_rule, path, None
    if alert_rule in ACTIVE:
        return alert_rule, path, param or None
    if alert_rule in PTK_RULES:
        return "ptk", path, None
    return None


def alert_instances(report):
    """Count the instances of every rule's alerts, scored or not."""
    counts = {}
    for site in report.get("site", []):
        for alert in site.get("alerts", []):
            key = str(alert.get("pluginid"))
            counts[key] = counts.get(key, 0) + len(alert.get("instances", []))
    return dict(sorted(counts.items(), key=lambda item: (len(item[0]), item[0])))


def reused_copies(har):
    """Count the exchanges in a session export that were answered from the crawl inventory."""
    return sum(bool(reused_copy(har_headers(entry["response"]))) for entry in har["log"]["entries"])


def observed_issues(report, base):
    """Return the scored (rule, path, parameter) keys a traditional JSON report names, and other rules."""
    found, unscored = set(), set()
    for site in report.get("site", []):
        for alert in site.get("alerts", []):
            try:
                rule = int(alert["pluginid"])
            except (KeyError, TypeError, ValueError):
                continue
            for instance in alert.get("instances", []):
                key = _key(rule, instance.get("uri", ""), instance.get("param", ""), base)
                if key is None:
                    unscored.add(rule)
                else:
                    found.add(key)
    return found, unscored


def score(found, expected=EXPECTED):
    """Count true positives, false positives and misses for each category of scored rules."""
    result = {}
    for category, rules in CATEGORIES.items():
        truth = {key for key in expected if key[0] in rules}
        seen = {key for key in found if key[0] in rules}
        hits, false, missed = truth & seen, seen - truth, truth - seen
        result[category] = {
            "true_positives": len(hits), "false_positives": len(false), "missed": len(missed),
            "precision": round(len(hits) / len(seen), 3) if seen else None,
            "recall": round(len(hits) / len(truth), 3) if truth else None,
            "false_positive_keys": sorted(map(_label, false)), "missed_keys": sorted(map(_label, missed)),
        }
    return result


def _label(key):
    rule, path, param = key
    return f"{rule} {path}" + (f" {param}" if param else "")


def options(mode, chrome, config=()):
    """ZAP options for a run: the reuse mode, PTK's browser and any given options, which win."""
    # PTK's active scan rule opens its own browser, Firefox unless told otherwise.
    browser = ("ptk.activescan.browserId=" + ("chrome-headless" if chrome else "firefox-headless"),)
    return MODES[mode] + browser + tuple(config)


def measure(installation, browser, mode, chrome, config=(), client=True, keep=None):
    with detection_site() as site, TemporaryDirectory() as tmp:
        work = Path(tmp)
        output = work / "alerts.json"
        started = time.monotonic()
        with (work / "automation.log").open("wb") as log:
            stop, code = launch_fixture_plan(plan(site, output, chrome, client), installation, browser, work, 900,
                                             stdout=log, chrome=chrome, config=options(mode, chrome, config))
        row = {"mode": mode, "config": list(config), "client_spider": client,
               "browser": "chrome" if chrome else "firefox", "runner_stop": stop, "exit_code": code,
               "elapsed_seconds": round(time.monotonic() - started),
               "origin_requests": len(site.arrivals()), "status": "incomplete"}
        if stop != "finished" or code != 0 or not output.exists():
            return {**row, "reason": "runner_incomplete"}
        report = json.loads(output.read_text(encoding="utf-8"))
        found, unscored = observed_issues(report, site.base)
        expected = EXPECTED if client else {key for key in EXPECTED if key[0] != "ptk"}
        row.update(score(found, expected), unscored_rules=sorted(unscored), alert_instances=alert_instances(report))
        session = work / SESSION_HAR
        if session.exists():
            with session.open("rb") as stream:
                row["reused_copies"] = reused_copies(decode_json(read_bytes(stream, MAX_HAR_BYTES), allow_bom=True))
        row["status"] = "measured"
        if keep is not None:
            keep.mkdir(parents=True, exist_ok=True)
            stem = f"{mode}-{int(time.time())}"
            (keep / f"alerts-{stem}.json").write_bytes(output.read_bytes())
            (keep / f"automation-{stem}.log").write_bytes((work / "automation.log").read_bytes())
        return row


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("installation", type=Path)
    parser.add_argument("browser", type=Path, help="installed Firefox executable, or Chrome with --chrome")
    parser.add_argument("--chrome", action="store_true")
    parser.add_argument("--modes", default=",".join(MODES))
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--no-client-spider", action="store_true", help="run only the Traditional Spider")
    parser.add_argument("--config", action="append", default=[], metavar="KEY=VALUE")
    parser.add_argument("--keep", type=Path, help="directory to keep each alert report in")
    args = parser.parse_args()
    modes = args.modes.split(",")
    if not set(modes) <= set(MODES) or args.repeats < 1:
        parser.error("invalid modes or repeats")
    if os.environ.get("WIREZAP_LOOPBACK_NETNS") != os.readlink("/proc/self/ns/net"):
        parser.error("Run through tests/with_loopback_only.py.")
    failed = False
    for _ in range(args.repeats):
        for mode in modes:
            row = measure(args.installation.resolve(), args.browser.resolve(), mode, args.chrome,
                          tuple(args.config), not args.no_client_spider, args.keep)
            print(json.dumps(row, sort_keys=True), flush=True)
            failed |= row["status"] != "measured"
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
