"""Measure vulnerability detection with crawl response reuse off, on by default and on for every response.

Runs the packaged spiders, the passive scan and an active scan of four rules
against ``fixture_wirezap_detection``, then compares the reported alerts with
the seeded issues: a true positive names a seeded issue, a false positive names
a scored rule anywhere else, and a miss is a seeded issue nobody reported.

``--edition`` scans one of the larger clinic editions of ``fixture_wirezap_clinic_editions`` instead:
``practice`` (seeded), ``patched`` (every issue fixed) or ``lookalikes`` (patched, with decoys). Those scans
sign in to the patient portal as a form user, crawl and attack as that user, and write rows for
``check_wirezap_clinic_gate.py``.

Run it in a loopback-only namespace::

    unshare --net -- python3 tests/with_loopback_only.py --inside "$(readlink /proc/self/ns/net)" \\
        python3 tests/benchmark_wirezap_detection.py <package> <chrome> --chrome
"""

import argparse
import json
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import time
from urllib.parse import urlsplit

from benchmark_wirezap_detection_corpus import TEMPLATE, seed_template
from evidence_wirezap_site_pair import reused_copy
from fixture_wirezap_detection import ACTIVE, EXPECTED, PASSIVE, PTK_ACTIVE_RULE, PTK_RULES, detection_site
import fixture_wirezap_clinic_editions as clinic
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


def _key(alert_rule, uri, param, base, passive=PASSIVE, active=ACTIVE, ptk=PTK_RULES):
    url = urlsplit(uri)
    if (url.scheme, url.netloc) != (urlsplit(base).scheme, urlsplit(base).netloc):
        return None
    path = url.path or "/"
    if alert_rule in passive:
        return alert_rule, path, None
    if alert_rule in active:
        return alert_rule, path, param or None
    if alert_rule in ptk:
        return "ptk", path, None
    return None


def report_instances(report):
    """Yield (plugin ID, instance) for every alert instance of a report.

    Reads the benchmark template's flat ``alerts`` list, one entry per instance, or a traditional JSON report,
    where a site can be listed twice with the same alerts: a repeated listing is read once.
    """
    if "alerts" in report:
        for alert in report["alerts"]:
            yield alert.get("pluginid"), alert
        return
    listed = set()
    for site in report.get("site", []):
        listing = json.dumps(site, sort_keys=True)
        if listing in listed:
            continue
        listed.add(listing)
        for alert in site.get("alerts", []):
            for instance in alert.get("instances", []):
                yield alert.get("pluginid"), instance


def alert_instances(report):
    """Count the instances of every rule's alerts, scored or not."""
    counts = {}
    for plugin, _ in report_instances(report):
        counts[str(plugin)] = counts.get(str(plugin), 0) + 1
    for site in report.get("site", []):  # rules whose alerts list no instance still appear
        for alert in site.get("alerts", []):
            counts.setdefault(str(alert.get("pluginid")), 0)
    return dict(sorted(counts.items(), key=lambda item: (len(item[0]), item[0])))


def reused_copies(har):
    """Count the exchanges in a session export that were answered from the crawl inventory."""
    return sum(bool(reused_copy(har_headers(entry["response"]))) for entry in har["log"]["entries"])


def observed_issues(report, base, passive=PASSIVE, active=ACTIVE, ptk=PTK_RULES):
    """Return the scored (rule, path, parameter) keys a report names, and other rules."""
    found, unscored = set(), set()
    for plugin, instance in report_instances(report):
        try:
            rule = int(plugin)
        except (TypeError, ValueError):
            continue
        key = _key(rule, instance.get("uri", ""), instance.get("param", ""), base, passive, active, ptk)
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


GATE_CATEGORIES = (("passive", clinic.PASSIVE), ("active", clinic.ACTIVE), ("browser", {"ptk": "PTK"}))
# PTK's DOM XSS modules (its zap-mapping.json): DAST spa_dom_xss, IAST iast_dom_xss, iast_dom_parser_xss and
# iast_dom_xss_secondary_sources, SAST dom-xss. The clinic seeds no other browser issue; PTK's other alerts,
# such as its recon notes on paths named /status, are listed with the unscored rules.
CLINIC_PTK = frozenset({200007, 210000, 210016, 210017, 220000})
# A DOM XSS alert on a page seeded with reflected XSS names that issue as it runs in the browser.
RECLASSIFIED = {"browser": frozenset({40012})}


# Three minutes: with 36 pages the Client Spider clicked the waiting room's button only 97 to 109 seconds in,
# and in one practice scan not within two minutes, so a crawl limit, not detection, decided the PTK finding.
def edition_plan(site, output, chrome, spider_minutes=3, active_minutes=10):
    """Crawl, wait for the passive scan and attack an edition, signed in to its portal as the patient."""
    sign_in = site.base + "/portal/sign-in"
    context = {
        "name": "docs", "urls": [site.base], "includePaths": [site.base.replace(".", r"\.") + "(?:/.*)?"],
        "excludePaths": [site.base.replace(".", r"\.") + re.escape(clinic.SIGN_OUT) + "(?:[?#].*)?"],
        "authentication": {"method": "form", "parameters": {
            "loginPageUrl": sign_in, "loginRequestUrl": sign_in,
            "loginRequestBody": "csrf_token=wirezap-csrf-placeholder&username={%username%}&password={%password%}"},
            "verification": {"method": "response", "loggedInRegex": r"\Q" + clinic.SIGNED_IN_MARK + r"\E",
                             "loggedOutRegex": r"\Q" + clinic.SIGNED_OUT_MARK + r"\E"}},
        "sessionManagement": {"method": "cookie"},
        "users": [{"name": "patient", "credentials": dict(clinic.PATIENT)}]}
    jobs = [fixture_spider_job(e, site.base, native_ajax=False, chrome=chrome) for e in ("spider", "spiderClient")]
    for job in jobs:
        job["parameters"]["maxDuration"] = spider_minutes
    # The Traditional Spider and the active scan sign in with the form user. The Client Spider crawls the
    # public pages for PTK: it signs in only with a browser-based method, and PTK waits for that sign-in.
    jobs[0]["parameters"]["user"] = "patient"
    rules = [{"id": rule, "strength": "medium", "threshold": "medium"} for rule in sorted(clinic.ACTIVE)]
    rules.append({"id": clinic.PTK_ACTIVE_RULE, "strength": "medium", "threshold": "medium"})
    jobs += [
        {"type": "passiveScan-wait", "parameters": {"maxDuration": 3}},
        {"type": "activeScan", "parameters": {"context": "docs", "user": "patient",
                                              "maxScanDurationInMins": active_minutes},
         "policyDefinition": {"defaultStrength": "medium", "defaultThreshold": "off", "rules": rules}},
        {"type": "passiveScan-wait", "parameters": {"maxDuration": 3}},
        {"type": "export", "parameters": {"type": "har", "source": "all", "context": "docs",
                                          "fileName": str(output.parent / SESSION_HAR)}},
        # The traditional templates list one alert reference's instances for all of a rule's alerts with
        # the same name and risk, which hid path traversal check 5 behind check 2.
        {"type": "report", "parameters": {"template": TEMPLATE, "reportDir": str(output.parent),
                                          "reportFile": output.stem}},
    ]
    return {"env": {"contexts": [context], "parameters": {"failOnError": True}}, "jobs": jobs}


def edition_score(found, edition):
    """Score an edition's findings for the gate: true positives, false positives and misses per category.

    A PTK alert on a page with a seeded issue of another class is listed as reclassified, not as a false
    positive: PTK's own engines report some of the server issues the scored rules look for.
    """
    expected = clinic.EXPECTED[edition]
    categories, detected, false, missed, reclassified = {}, set(), set(), set(), set()
    for category, rules in GATE_CATEGORIES:
        truth = {key for key in expected if key[0] in rules}
        seen = {key for key in found if key[0] in rules}
        neighbours = {path for rule, path, _ in expected if rule in RECLASSIFIED.get(category, ())}
        other = {key for key in seen - truth if key[1] in neighbours}
        hits, wrong, lost = truth & seen, seen - truth - other, truth - seen
        categories[category] = {
            "seeded": len(truth), "true_positives": len(hits), "false_positives": len(wrong), "missed": len(lost),
            "precision": round(len(hits) / len(hits | wrong), 3) if hits | wrong else None,
            "recall": round(len(hits) / len(truth), 3) if truth else None}
        detected |= hits
        false |= wrong
        missed |= lost
        reclassified |= other
    return {"categories": categories, "detected": sorted(map(_label, detected)),
            "false_positives": sorted(map(_label, false)), "missed": sorted(map(_label, missed)),
            "reclassified": sorted(map(_label, reclassified))}


def measure_edition(installation, browser, edition, chrome, config=(), keep=None, spider_minutes=3,
                    active_minutes=10):
    with clinic.clinic_site(edition) as site, TemporaryDirectory() as tmp:
        work = Path(tmp)
        output = work / "alerts.json"
        started = time.monotonic()
        seed_template(work / "profile")
        with (work / "automation.log").open("wb") as log:
            timeout = 300 + 60 * (spider_minutes * 2 + active_minutes)
            stop, code = launch_fixture_plan(edition_plan(site, output, chrome, spider_minutes, active_minutes),
                                             installation, browser, work, timeout, stdout=log, chrome=chrome,
                                             config=options("default", chrome, config))
        arrivals = site.arrivals()
        row = {"record": "detection_clinic", "edition": edition, "config": list(config),
               "browser": "chrome" if chrome else "firefox", "runner_stop": stop, "exit_code": code,
               "elapsed_seconds": round(time.monotonic() - started), "origin_requests": len(arrivals),
               "signed_in_requests": sum(a.signed_in for a in arrivals),
               "sign_ins": sum(a.method == "POST" and a.path == "/portal/sign-in" and a.status == 303
                               for a in arrivals),
               "sign_out_requests": sum(a.path == clinic.SIGN_OUT for a in arrivals),
               "sessions_ended": sum(a.path == clinic.SIGN_OUT and a.signed_in for a in arrivals),
               "seeded": len(clinic.EXPECTED[edition]), "negatives": len(clinic.negatives(edition)),
               "status": "incomplete"}
        if keep is not None:
            keep.mkdir(parents=True, exist_ok=True)
            stem = f"{edition}-{int(time.time())}"
            for name, target in (("alerts.json", f"alerts-{stem}.json"), ("automation.log", f"automation-{stem}.log"),
                                 (SESSION_HAR, f"session-{stem}.har"), ("profile/zap.log", f"zap-{stem}.log")):
                if (work / name).exists():
                    (keep / target).write_bytes((work / name).read_bytes())
            (keep / f"arrivals-{stem}.json").write_text(json.dumps([a.__dict__ for a in arrivals]), encoding="utf-8")
            row["kept_as"] = stem
        if stop != "finished" or code != 0 or not output.exists():
            return {**row, "reason": "runner_incomplete"}
        report = json.loads(output.read_text(encoding="utf-8"))
        found, unscored = observed_issues(report, site.base, clinic.PASSIVE, clinic.ACTIVE, CLINIC_PTK)
        row.update(edition_score(found, edition), unscored_rules=sorted(unscored),
                   alert_instances=alert_instances(report), status="measured")
        return row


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
    parser.add_argument("--edition", choices=("classic",) + clinic.EDITIONS, action="append",
                        help="clinic editions to scan (default classic); repeat for more")
    parser.add_argument("--output", type=Path, help="with --edition: append each row to this JSON lines file")
    parser.add_argument("--active-minutes", type=int, default=10, help="with --edition: longest active scan")
    args = parser.parse_args()
    modes = args.modes.split(",")
    if not set(modes) <= set(MODES) or args.repeats < 1:
        parser.error("invalid modes or repeats")
    if os.environ.get("WIREZAP_LOOPBACK_NETNS") != os.readlink("/proc/self/ns/net"):
        parser.error("Run through tests/with_loopback_only.py.")
    failed = False
    editions = [edition for edition in args.edition or () if edition != "classic"]
    for _ in range(args.repeats):
        for edition in editions:
            row = measure_edition(args.installation.resolve(), args.browser.resolve(), edition, args.chrome,
                                  tuple(args.config), args.keep, active_minutes=args.active_minutes)
            line = json.dumps(row, sort_keys=True)
            print(line, flush=True)
            if args.output is not None:
                with args.output.open("a", encoding="utf-8") as out:
                    out.write(line + "\n")
            failed |= row["status"] != "measured"
        if args.edition and "classic" not in args.edition:
            continue
        for mode in modes:
            row = measure(args.installation.resolve(), args.browser.resolve(), mode, args.chrome,
                          tuple(args.config), not args.no_client_spider, args.keep)
            print(json.dumps(row, sort_keys=True), flush=True)
            failed |= row["status"] != "measured"
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
