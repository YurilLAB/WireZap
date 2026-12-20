#!/usr/bin/env python3
"""Scan the OWASP Benchmark and score every test case against its published ground truth.

    benchmark_wirezap_owasp_benchmark.py <installation> --data DIR [--target https://localhost:8443/benchmark]
        [--section cmdi --section sqli ...] [--seeding spider|requests] [--threads 4] [--scan-minutes 120]
        [--config KEY=VALUE ...] [--label TEXT] [--output rows.jsonl]

The OWASP Benchmark (https://github.com/OWASP-Benchmark/BenchmarkJava, version 1.2) is a Java web
application of 2,740 test cases, each a servlet that is either vulnerable or a safe look-alike, with the
answer in ``expectedresults-1.2.csv``. Run it with its Docker image::

    docker run -d --name benchmark -p 127.0.0.1:8443:8443 \\
        --entrypoint /owasp/BenchmarkJava/runRemoteAccessibleBenchmark.sh owasp/benchmark -q
    docker cp benchmark:/owasp/BenchmarkJava/expectedresults-1.2.csv DIR/
    docker cp benchmark:/owasp/BenchmarkJava/data/benchmark-crawler-http.xml DIR/

Each section (a vulnerability class) is scanned in a fresh daemon, as ZAP's own daily Benchmark scan does
(https://github.com/zapbot/zap-mgmt-scripts, ``scans/benchmark``): only the section's rules, at medium
strength and threshold, 4 threads, ``scanner.injectable=15`` (query, form, cookies and headers) and headers
scanned on every request. The section's test pages (``BenchmarkTestNNNNN.html``) are not attacked.

``--seeding`` says how the test requests reach the Sites tree:

* ``spider``: the Traditional Spider crawls the section's index, as ZAP's scan does. Some inputs are set by
  the pages' scripts, so the crawl alone does not give every test its input.
* ``requests``: every test's own request, as the Benchmark's crawler file describes it (form fields, query
  parameters, a header or a cookie), is sent through the daemon first. This scores the scan rules alone.

The Benchmark's path traversal cases include file writes: a scan that names ``/etc/passwd`` empties it, and
later cases that read it show nothing. Use a fresh container for each section, and record how it was run with
``--setup`` (for example, ``/etc/passwd`` mounted read-only).

A test counts as reported when an alert of one of the section's rules names its servlet. Each row gives the
true and false positives and negatives, the true and false positive rates and the Benchmark score (true
positive rate minus false positive rate), the reported tests by number, and the scan's requests and time by
rule, how many parameter names WireZap probed and then attacked (``name_probes``), and how many alerts
WireZap's alert precision checks dropped, by rule (``precision_drops``).
"""

import argparse
import csv
import json
import re
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import quote, urlencode, urlsplit

from live_wirezap_spider_discovery import (ZapApiError, _stop_daemon, configure_context, launch_daemon, unwrap,
                                           wait_for_api)

RECORD = "owasp_benchmark"
DEFAULT_TARGET = "https://localhost:8443/benchmark"
EXPECTED = "expectedresults-1.2.csv"
CRAWLER = "benchmark-crawler-http.xml"

# The rules that report each class, as in ZAP's Benchmark scans; ldapi and xpathi are WireZap's additions, and
# so is its own path traversal rule (300001), which finds the cases that only say whether a file exists.
SECTIONS = {
    "cmdi": (90020,),
    "sqli": (40018, 40019, 40020, 40021, 40022, 40027),
    "xss": (40012,),
    "pathtraver": (6, 300001),
    "ldapi": (40015,),
    "xpathi": (90021,),
}
SEEDINGS = ("spider", "requests")
# WireZap's statistics of parameter names probed and then attacked.
NAME_PROBES = "stats.wirezap.ascan.paramNames"
PRECISION_DROPS = "stats.wirezap.alerts.precision."
TEST_NAME = re.compile(r"BenchmarkTest(\d{5})")
SERVLET_PATH = re.compile(r"/[a-z]+-\d\d/BenchmarkTest(\d{5})/?$")


def read_expected(path):
    """``{number: (section, vulnerable, cwe)}`` from the Benchmark's expected results file."""
    expected = {}
    with open(path, newline="", encoding="utf-8") as handle:
        for row in csv.reader(handle):
            if not row or row[0].lstrip().startswith("#"):
                continue
            match = TEST_NAME.fullmatch(row[0].strip())
            if match is None or len(row) < 4:
                raise ValueError(f"Unexpected row in the expected results: {row!r}")
            vulnerable = row[2].strip().lower()
            if vulnerable not in ("true", "false"):
                raise ValueError(f"Unexpected verdict in the expected results: {row!r}")
            expected[match.group(1)] = (row[1].strip(), vulnerable == "true", int(row[3]))
    return expected


def read_requests(path):
    """``{number: request}`` from the Benchmark's crawler file: the URL and each input the test reads."""
    text = Path(path).read_bytes()
    if b"<!DOCTYPE" in text or b"<!ENTITY" in text:
        raise ValueError("The crawler file must not declare a document type or entities")
    requests = {}
    for test in ET.fromstring(text).iter("benchmarkTest"):
        match = TEST_NAME.fullmatch(test.get("tcName", ""))
        if match is None:
            raise ValueError(f"Unexpected test in the crawler file: {test.attrib!r}")
        request = {"url": test.get("URL"), "query": [], "form": [], "headers": [], "cookies": []}
        for child in test:
            pair = (child.get("name", ""), child.get("value", ""))
            key = {"getparam": "query", "formparam": "form", "header": "headers", "cookie": "cookies"}.get(child.tag)
            if key is None:
                raise ValueError(f"Unexpected input {child.tag!r} in {test.get('tcName')}")
            request[key].append(pair)
        requests[match.group(1)] = request
    return requests


def raw_request(request):
    """The test's request as the Benchmark's crawler sends it: a POST with any query, form, header and cookie."""
    url = request["url"]
    if request["query"]:
        url += "?" + urlencode(request["query"])
    parts = urlsplit(url)
    body = urlencode(request["form"])
    lines = [f"POST {url} HTTP/1.1", f"Host: {parts.netloc}",
             "Content-Type: application/x-www-form-urlencoded", f"Content-Length: {len(body.encode())}"]
    lines += [f"{name}: {value}" for name, value in request["headers"]]
    if request["cookies"]:
        lines.append("Cookie: " + "; ".join(f"{name}={quote(value, safe='')}" for name, value in request["cookies"]))
    return "\r\n".join(lines) + "\r\n\r\n" + body


def reported_tests(alerts, rules, target):
    """The tests an alert of one of ``rules`` names, by number, with the rules that named each."""
    reported = {}
    wanted = {str(rule) for rule in rules}
    for alert in alerts:
        if str(alert.get("pluginId")) not in wanted:
            continue
        url = alert.get("url", "")
        if not url.startswith(target):
            continue
        match = SERVLET_PATH.search(urlsplit(url).path)
        if match is not None:
            reported.setdefault(match.group(1), set()).add(str(alert.get("pluginId")))
    return reported


def alerts_on(alerts, rules, numbers):
    """What the section's rules reported on the given tests: enough to tell which check raised each."""
    wanted = {str(rule) for rule in rules}
    found = []
    for alert in alerts:
        match = SERVLET_PATH.search(urlsplit(alert.get("url", "")).path)
        if str(alert.get("pluginId")) in wanted and match is not None and match.group(1) in numbers:
            found.append({"test": match.group(1), "pluginId": str(alert.get("pluginId")),
                          "alertRef": alert.get("alertRef", ""), "param": alert.get("param", ""),
                          "attack": alert.get("attack", "")[:200], "evidence": alert.get("evidence", "")[:200],
                          "otherinfo": alert.get("other", "")[:400]})
    return sorted(found, key=lambda a: (a["test"], a["alertRef"], a["param"]))


def score(expected, section, reported):
    """The confusion matrix of one section, its rates and the Benchmark score (TPR - FPR)."""
    tests = {number: vulnerable for number, (name, vulnerable, _) in expected.items() if name == section}
    tp = sorted(n for n, v in tests.items() if v and n in reported)
    fn = sorted(n for n, v in tests.items() if v and n not in reported)
    fp = sorted(n for n, v in tests.items() if not v and n in reported)
    tn = sorted(n for n, v in tests.items() if not v and n not in reported)
    tpr = len(tp) / (len(tp) + len(fn)) if tp or fn else 0.0
    fpr = len(fp) / (len(fp) + len(tn)) if fp or tn else 0.0
    return {"tests": len(tests), "true_positives": len(tp), "false_negatives": len(fn),
            "false_positives": len(fp), "true_negatives": len(tn), "tpr": round(tpr, 4), "fpr": round(fpr, 4),
            "score": round(tpr - fpr, 4), "reported_vulnerable": tp, "reported_safe": fp,
            "outside_section": sorted(n for n in reported if n not in tests)}


def _wait(api, component, scan, deadline):
    while time.monotonic() < deadline:
        if int(unwrap(api.call(component, "view", "status", scanId=scan))) >= 100:
            return True
        time.sleep(2)
    return False


def _policy(api, name, rules):
    """A policy of the section's rules that the installation has, at medium strength and threshold.

    Returns the rules it does not have: stock ZAP has no WireZap rule (300001), and asking it to enable one
    is refused, so the scan runs with the rest and the row records what was missing."""
    api.call("ascan", "action", "addScanPolicy", scanPolicyName=name, alertThreshold="MEDIUM",
             attackStrength="MEDIUM")
    api.call("ascan", "action", "disableAllScanners", scanPolicyName=name)
    known = {str(scanner.get("id")) for scanner in unwrap(api.call("ascan", "view", "scanners",
                                                                  scanPolicyName=name), "scanners") or []
             if isinstance(scanner, dict)}
    missing = [rule for rule in rules if str(rule) not in known]
    rules = [rule for rule in rules if str(rule) in known]
    if not rules:
        raise ValueError(f"the installation has none of the section's rules {missing}")
    ids = ",".join(str(rule) for rule in rules)
    api.call("ascan", "action", "enableScanners", ids=ids, scanPolicyName=name)
    for rule in rules:
        api.call("ascan", "action", "setScannerAttackStrength", id=str(rule), attackStrength="MEDIUM",
                 scanPolicyName=name)
        api.call("ascan", "action", "setScannerAlertThreshold", id=str(rule), alertThreshold="MEDIUM",
                 scanPolicyName=name)
    return missing


def _rule_progress(api, scan):
    """Requests, time and alerts of each rule of a finished scan."""
    rules = {}
    for host in unwrap(api.call("ascan", "view", "scanProgress", scanId=scan), "scanProgress") or []:
        if not isinstance(host, dict) or "HostProcess" not in host:
            continue
        for entry in host["HostProcess"]:
            fields = entry.get("Plugin", entry) if isinstance(entry, dict) else entry
            if isinstance(fields, list) and len(fields) >= 7:
                name, rule, _, status, millis, requests, alerts = fields[:7]
                rules[str(rule)] = {"name": name, "status": status, "millis": int(millis),
                                    "requests": int(requests), "alerts": int(alerts)}
    return rules


def measure(installation, data, section, *, target=DEFAULT_TARGET, seeding="spider", threads=4,
            scan_minutes=120, config=(), label="", setup=""):
    if section not in SECTIONS or seeding not in SEEDINGS:
        raise ValueError("Unknown section or seeding")
    expected = read_expected(data / EXPECTED)
    rules = SECTIONS[section]
    row = {"record": RECORD, "label": label, "setup": setup, "section": section, "seeding": seeding,
           "rules": list(rules),
           "threads": threads, "scan_minutes": scan_minutes, "config": sorted(config)}
    settings = [f"scanner.threadPerHost={threads}", f"scanner.maxScanDurationInMins={scan_minutes}",
                f"scanner.maxRuleDurationInMins={scan_minutes}", "scanner.injectable=15",
                "scanner.scanHeadersAllRequests=true", "spider.maxDuration=0", *config]
    started = time.monotonic()
    with TemporaryDirectory() as tmp:
        work = Path(tmp)
        with (work / "zap.out").open("wb") as out:
            process, api = launch_daemon(installation, work, stdout=out, config=settings)
            try:
                if not wait_for_api(api, process, time.monotonic() + 180):
                    return {**row, "status": "incomplete", "reason": "api_unavailable"}
                context = configure_context(api, "benchmark", [re.escape(f"{target}/{section}") + ".*"])
                api.call("ascan", "action", "excludeFromScan", regex=r".*/BenchmarkTest\d{5}\.html.*")
                seeded = time.monotonic()
                if seeding == "spider":
                    crawl = str(unwrap(api.call("spider", "action", "scan", url=f"{target}/{section}-Index.html",
                                                recurse="true", contextName="benchmark"), "scan"))
                    if not _wait(api, "spider", crawl, time.monotonic() + 3600):
                        return {**row, "status": "incomplete", "reason": "crawl_unfinished",
                                "exit_code": _stop_daemon(process, api)}
                else:
                    requests = read_requests(data / CRAWLER)
                    numbers = [n for n, (name, _, _) in expected.items() if name == section]
                    for number in numbers:
                        api.call("core", "action", "sendRequest", request=raw_request(requests[number]),
                                 followRedirects="false")
                row["seed_seconds"] = round(time.monotonic() - seeded, 1)
                urls = unwrap(api.call("core", "view", "urls", baseurl=f"{target}/{section}"), "urls")
                row["seeded_servlets"] = len({m.group(1) for u in urls
                                              if (m := SERVLET_PATH.search(urlsplit(u).path))})
                row["missing_rules"] = _policy(api, "benchmark", rules)
                scan_started = time.monotonic()
                # No URL: the scan covers every node of the context.
                scan = str(unwrap(api.call("ascan", "action", "scan", recurse="true", contextId=context,
                                           scanPolicyName="benchmark"), "scan"))
                scanned = _wait(api, "ascan", scan, time.monotonic() + 60 * scan_minutes + 300)
                row["scan_seconds"] = round(time.monotonic() - scan_started, 1)
                row["rule_progress"] = _rule_progress(api, scan)
                row["scan_requests"] = sum(r["requests"] for r in row["rule_progress"].values())
                alerts = unwrap(api.call("alert", "view", "alerts", baseurl=target, start="0", count="1000000"),
                                "alerts")
                version = unwrap(api.call("core", "view", "version"), "version")
                probes = unwrap(api.call("stats", "view", "stats", keyPrefix=NAME_PROBES), "stats")
                row["name_probes"] = probes if isinstance(probes, dict) else {}
                drops = unwrap(api.call("stats", "view", "stats", keyPrefix=PRECISION_DROPS), "stats")
                row["precision_drops"] = drops if isinstance(drops, dict) else {}
            except (OSError, ZapApiError, ValueError, KeyError, IndexError, TypeError) as error:
                print(f"owasp benchmark: {error}", file=sys.stderr)
                return {**row, "status": "incomplete", "reason": repr(error)[:300],
                        "exit_code": _stop_daemon(process, api)}
            code = _stop_daemon(process, api)
    reported = reported_tests(alerts, rules, target)
    scored = score(expected, section, reported)
    return {**row, "status": "measured" if scanned else "incomplete", "exit_code": code, "version": version,
            "elapsed_seconds": round(time.monotonic() - started), "alerts": len(alerts),
            "rules_by_test": {n: sorted(r) for n, r in sorted(reported.items())},
            "false_positive_alerts": alerts_on(alerts, rules, set(scored["reported_safe"])), **scored}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("installation", type=Path)
    parser.add_argument("--data", type=Path, required=True,
                        help=f"a folder with the Benchmark's {EXPECTED} and {CRAWLER}")
    parser.add_argument("--target", default=DEFAULT_TARGET)
    parser.add_argument("--section", action="append", choices=sorted(SECTIONS))
    parser.add_argument("--seeding", choices=SEEDINGS, default="spider")
    parser.add_argument("--threads", type=int, choices=range(1, 41), default=4, metavar="1-40")
    parser.add_argument("--scan-minutes", type=int, choices=range(1, 241), default=120, metavar="1-240")
    parser.add_argument("--config", action="append", default=[], metavar="KEY=VALUE")
    parser.add_argument("--label", default="")
    parser.add_argument("--setup", default="", help="how the Benchmark was run, recorded in each row")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    if any("=" not in option for option in args.config):
        parser.error("--config takes KEY=VALUE")
    failed = False
    for section in args.section or ("cmdi", "sqli", "xss", "pathtraver"):
        row = measure(args.installation.resolve(), args.data, section, target=args.target.rstrip("/"),
                      seeding=args.seeding, threads=args.threads, scan_minutes=args.scan_minutes,
                      config=args.config, label=args.label, setup=args.setup)
        line = json.dumps(row, sort_keys=True)
        print(line, flush=True)
        if args.output is not None:
            with args.output.open("a", encoding="utf-8") as out:
                out.write(line + "\n")
        failed |= row["status"] != "measured"
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
