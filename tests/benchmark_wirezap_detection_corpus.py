"""Measure detection on the seeded corpus: precision and recall for each class of issue.

Runs a packaged scan of one corpus edition (``fixture_wirezap_detection_corpus``) and scores every alert it
raised. The scan writes them with its own report template: the bundled traditional templates list an alert's
instances by name and risk, so alerts of one rule with different references share one list, and they would
lose detections. The run also lifts the limit on instances of systemic alerts for each host, because the
corpus seeds several such cases on its one host.

An alert's class comes from its alert reference or rule (``CLASSES``). It is a true positive when it names a
seeded case of its class: the page and, for an injection, the parameter. Anywhere else, including the fixed
twins and decoys, it is a false positive, except where it names a seeded case's issue under a neighbouring
class (``NEIGHBOURS``), which is listed as reclassified. A seeded case no alert names is a miss.

* ``server``: the Traditional Spider, the passive scan and an active scan of the scored rules.
* ``browser``: the Traditional and Client Spiders, the passive scan and an active scan of the scored rules
  and the DOM rules, with the browser the spiders use: PTK's rule, or in stock ZAP the DOM XSS add-on's
  rule 40026. The plan lists both, and each installation runs the one it has.

Each run prints one JSON row. ``tests/check_wirezap_detection_gate.py`` compares rows with the recorded
baseline. Run it in a loopback-only namespace::

    unshare --net -- python3 tests/with_loopback_only.py --inside "$(readlink /proc/self/ns/net)" \\
        python3 tests/benchmark_wirezap_detection_corpus.py <installation> <firefox> --edition server
"""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import time
from urllib.parse import urlsplit

from fixture_wirezap_detection_corpus import (CLASSES, DOM_XSS_RULE, EDITIONS, NEIGHBOURS, PTK_ALERTS, alert_class,
                                              cases, corpus_site, rule_id)
from live_wirezap_spider_discovery import fixture_spider_job, launch_fixture_plan

# Rules that only prepare others: the persistent XSS rule needs its prime and spider rules.
HELPER_RULES = {"xss-persistent": (40016, 40017)}
# Time-based SQL rules for other databases than SQLite would only slow the scan.
SKIPPED_RULES = frozenset({40019, 40020, 40021, 40022, 40027})
PTK_ACTIVE_RULE = 230000
CATEGORIES = ("passive", "active", "browser")

# A report template, kept in the run's own ZAP home, that lists every alert of each alert group.
TEMPLATE = "wirezap-benchmark-alerts"
TEMPLATE_YAML = """name: WireZap benchmark alerts
format: JSON
mode: TEXT
extension: json
"""
_FIELD = '"{0}": "[(${{helper.legacyEscapeText(alert.{0}, true)}})]"'
TEMPLATE_BODY = (
    '{"alerts": [[#th:block th:each="group, groupState: ${helper.getChildren(alertTree, false)}"]'
    '[#th:block th:each="node, nodeState: ${helper.getChildren(group, true)}" th:with="alert=${node.userObject}"]'
    '[#th:block th:if="${!(groupState.first and nodeState.first)}"],[/th:block]\n'
    '{"pluginid": "[(${alert.pluginId})]", "risk": "[(${alert.risk})]", "confidence": "[(${alert.confidence})]", '
    + ", ".join(_FIELD.format(name) for name in ("alertRef", "name", "uri", "method", "attack", "evidence"))
    + ', "param": "[(${helper.legacyEscapeTextAlertParam(alert, true)})]"}[/th:block][/th:block]\n]}\n')


def seed_template(home):
    """Add the benchmark's report template to a ZAP home directory before ZAP starts."""
    folder = home / "reports" / TEMPLATE
    folder.mkdir(parents=True)
    (folder / "template.yaml").write_text(TEMPLATE_YAML, encoding="utf-8")
    (folder / "report.json").write_text(TEMPLATE_BODY, encoding="utf-8")


def case_id(case):
    return f"{case.cls}/{case.variant}"


def active_rules(edition):
    """The active rule IDs a scan of the edition runs."""
    rules = set()
    for name in {case.cls for case in cases(edition)}:
        category, ids = CLASSES[name]
        if category == "active":
            # Directory browsing also has a passive rule, which the passive scan runs.
            # PTK's alert IDs are not scan rules; its own rule runs them.
            scan_rules = {rule_id(rule) for rule in ids if rule_id(rule) < PTK_ALERTS}
            rules |= (scan_rules - SKIPPED_RULES - {10033}) | set(HELPER_RULES.get(name, ()))
    if edition == "browser":
        # Each installation runs the DOM rule it has: PTK in WireZap, the DOM XSS add-on in stock ZAP.
        rules |= {PTK_ACTIVE_RULE, DOM_XSS_RULE}
    return sorted(rules)


def plan(site, output, *, browser_id, spider_minutes=2, client_minutes=3, active_minutes=20, threads=6):
    base = site.base
    context = {"name": "corpus", "urls": [base + "/"], "includePaths": [base.replace(".", r"\.") + "(?:/.*)?"]}
    spider = fixture_spider_job("spider", base, native_ajax=False)
    spider["parameters"].update(context="corpus", maxDuration=spider_minutes)
    jobs = [spider]
    if site.edition == "browser":
        client = fixture_spider_job("spiderClient", base, native_ajax=False, chrome=browser_id.startswith("chrome"))
        client["parameters"].update(context="corpus", maxDuration=client_minutes, browserId=browser_id)
        jobs.append(client)
    rules = [{"id": rule, "strength": "medium", "threshold": "medium"} for rule in active_rules(site.edition)]
    jobs += [
        {"type": "passiveScan-wait", "parameters": {"maxDuration": 5}},
        {"type": "activeScan", "parameters": {"context": "corpus", "maxScanDurationInMins": active_minutes,
                                              "threadPerHost": threads},
         "policyDefinition": {"defaultStrength": "medium", "defaultThreshold": "off", "rules": rules}},
        {"type": "passiveScan-wait", "parameters": {"maxDuration": 5}},
        {"type": "report", "parameters": {"template": TEMPLATE, "reportDir": str(output.parent),
                                          "reportFile": output.stem}},
    ]
    return {"env": {"contexts": [context], "parameters": {"failOnError": True}}, "jobs": jobs}


def _param_classes(edition):
    return {case.cls for case in cases(edition) if case.param}


def observed(report, base, edition):
    """The (class, path, parameter) keys the report names for the edition's classes, and other rules' counts."""
    classes = {case.cls for case in cases(edition)}
    with_param = _param_classes(edition)
    origin = urlsplit(base)[:2]
    found, unscored = {}, Counter()
    for alert in report.get("alerts", []):
        try:
            rule = int(alert["pluginid"])
        except (KeyError, TypeError, ValueError):
            continue
        cls = alert_class(rule, alert.get("alertRef"))
        url = urlsplit(alert.get("uri", ""))
        if cls not in classes or url[:2] != origin:
            unscored[str(rule)] += 1
            continue
        param = (alert.get("param") or None) if cls in with_param else None
        found.setdefault((cls, url.path or "/", param), set()).add(rule)
    return found, dict(sorted(unscored.items(), key=lambda item: (len(item[0]), item[0])))


def score(found, edition):
    """Score found keys against the edition's cases, per category and per class."""
    all_cases = cases(edition)
    seeded = [case for case in all_cases if case.vulnerable]
    owner = {key: case for case in all_cases for key in case.keys()}
    detected = {case_id(case) for case in seeded if case.keys() & found.keys()}
    true_keys = {key for case in seeded for key in case.keys()}
    # An alert that names a seeded case's issue under a neighbouring class is neither a hit nor a false positive.
    # A neighbouring class without a parameter matches by page.
    neighbour_keys = {(cls, path, param) for cls, path, param in found.keys() - true_keys
                      if any(key in true_keys for other in NEIGHBOURS.get(cls, ())
                             for key in ((other, path, param), (other, path, None)))}
    false_keys = sorted(found.keys() - true_keys - neighbour_keys, key=str)

    def label(key):
        cls, path, param = key
        case = owner.get(key)
        where = f" ({case.kind} {case.variant})" if case else ""
        return f"{cls} {path}" + (f" {param}" if param else "") + where

    def metrics(names):
        truth = [case for case in seeded if case.cls in names]
        hits = sum(case_id(case) in detected for case in truth)
        false = sum(key[0] in names for key in false_keys)
        return {"seeded": len(truth), "true_positives": hits, "false_positives": false,
                "missed": len(truth) - hits,
                "precision": round(hits / (hits + false), 3) if hits + false else None,
                "recall": round(hits / len(truth), 3) if truth else None}

    classes = sorted({case.cls for case in all_cases})
    by_category = {c: metrics({n for n in classes if CLASSES[n][0] == c}) for c in CATEGORIES
                   if any(CLASSES[n][0] == c for n in classes)}
    return {
        "categories": by_category,
        "classes": {name: metrics({name}) for name in classes},
        "detected": sorted(detected),
        "missed": sorted(case_id(case) for case in seeded if case_id(case) not in detected),
        "false_positives": [label(key) for key in false_keys],
        "reclassified": [label(key) for key in sorted(neighbour_keys, key=str)],
        "negatives": sum(not case.vulnerable for case in all_cases),
    }


def options(browser_id, config=()):
    # PTK's active rule opens its own browser, Firefox unless told otherwise; give it the spiders' browser.
    # Without a systemic limit every instance of an alert tagged systemic stays in the report.
    return ("ptk.activescan.browserId=" + browser_id, "alert.systemicLimit=0") + tuple(config)


def measure(installation, browser, edition, *, chrome=False, config=(), keep=None, spider_minutes=2,
            client_minutes=3, active_minutes=20, threads=6, timeout=2400):
    browser_id = "chrome-headless" if chrome else "firefox-headless"
    with corpus_site(edition) as site, TemporaryDirectory() as tmp:
        work = Path(tmp)
        output = work / "alerts.json"
        seed_template(work / "profile")
        started = time.monotonic()
        with (work / "automation.log").open("wb") as log:
            stop, code = launch_fixture_plan(
                plan(site, output, browser_id=browser_id, spider_minutes=spider_minutes,
                     client_minutes=client_minutes, active_minutes=active_minutes, threads=threads),
                installation, browser, work, timeout, stdout=log, chrome=chrome, config=options(browser_id, config))
        row = {"record": "detection_corpus", "edition": edition, "browser": "chrome" if chrome else "firefox",
               "config": list(config), "runner_stop": stop, "exit_code": code,
               "elapsed_seconds": round(time.monotonic() - started), "origin_requests": len(site.arrivals()),
               "cases": len(cases(edition)), "status": "incomplete"}
        if keep is not None:
            keep.mkdir(parents=True, exist_ok=True)
            stem = f"{edition}-{int(time.time())}"
            for name in ("alerts.json", "automation.log"):
                if (work / name).exists():
                    (keep / f"{stem}-{name}").write_bytes((work / name).read_bytes())
        # The plan fails on an error; warnings (exit code 2) still give a complete report.
        if stop not in ("finished", "process_error") or code not in (0, 2) or not output.exists():
            return {**row, "reason": "runner_incomplete"}
        found, unscored = observed(json.loads(output.read_text(encoding="utf-8")), site.base, edition)
        row.update(score(found, edition), unscored_alert_instances=unscored, status="measured")
        return row


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("installation", type=Path)
    parser.add_argument("browser", type=Path, help="installed Firefox executable, or Chrome with --chrome")
    parser.add_argument("--edition", choices=EDITIONS, action="append")
    parser.add_argument("--chrome", action="store_true")
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--config", action="append", default=[], metavar="KEY=VALUE")
    parser.add_argument("--threads", type=int, default=6, help="active scan threads per host")
    parser.add_argument("--keep", type=Path, help="directory to keep each report and log in")
    parser.add_argument("--output", type=Path, help="also append each row to this JSON lines file")
    args = parser.parse_args()
    if args.repeats < 1 or not 1 <= args.threads <= 32:
        parser.error("invalid repeats or threads")
    if os.environ.get("WIREZAP_LOOPBACK_NETNS") != os.readlink("/proc/self/ns/net"):
        parser.error("Run through tests/with_loopback_only.py.")
    failed = False
    for _ in range(args.repeats):
        for edition in args.edition or ["server"]:
            row = measure(args.installation.resolve(), args.browser.resolve(), edition, chrome=args.chrome,
                          config=tuple(args.config), keep=args.keep, threads=args.threads)
            line = json.dumps(row, sort_keys=True)
            print(line, flush=True)
            if args.output:
                with args.output.open("a", encoding="utf-8") as stream:
                    stream.write(line + "\n")
            failed |= row["status"] != "measured"
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
