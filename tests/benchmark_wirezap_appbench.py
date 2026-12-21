#!/usr/bin/env python3
"""Measure a ZAP installation on the application benchmark: detection, false positives and crawl coverage.

    benchmark_wirezap_appbench.py <installation> --mode detect [--seed N] [--copies N] [--browser PATH --chrome]
        [--threads 6] [--scan-minutes 90] [--label TEXT] [--output rows.jsonl] [--keep DIR]
    benchmark_wirezap_appbench.py <installation> --mode crawl --engine spider|ajax|client|adaptive[-changes|-browser]
        [--minutes 5] [--anonymous] [--browser PATH --chrome] ...
    benchmark_wirezap_appbench.py <installation> --mode assess [--desktop] [--engine adaptive-changes] ...

The site is ``fixture_wirezap_appbench``: 576 cases at the default size, every bug with a fixed twin that
takes the same request, and decoys that look like bugs. Run it in a loopback-only network namespace
(``tests/with_loopback_only.py``), as the other live benchmarks are run.

``detect``: every case's entry request is sent through a fresh daemon (signed in where the case needs it), so
the Sites tree holds exactly the site's entries; the passive scan reads them and an active scan runs the rules
of the scored classes that the installation has, at medium strength and threshold. This scores the scan
rules alone, apart from any crawler. With ``--browser`` the DOM rules run too: PTK's in WireZap, the DOM XSS
add-on's (40026) in stock ZAP.

Each alert of a scored class (``CLASSES``) is matched to the cases of its class at its page, and to the
parameter the bug reads where the request names parameters:

* on a vulnerable case: a detection;
* on its fixed twin, a decoy, another parameter of a vulnerable case, or any other page: a false positive,
  listed as ``twin``, ``decoy``, ``parameter`` or ``elsewhere``;
* on a page whose own bug causes it (``Case.exempt``) or on a bug of a neighbouring class (``NEIGHBOURS``):
  neither, and listed.

``crawl``: one spider crawls the site from its home page, signed in unless ``--anonymous`` (a replacer rule
adds the session cookie to every request, the same way for every engine). The server's own log says which
case entries the crawl made, by discovery mechanism. No scan runs.

``assess``: a whole assessment, as a user runs one: signed in, one spider (the Adaptive Spider sending changes by
default) crawls the site, the passive scan reads what it found, an active scan runs the scored rules over the
crawled site, and an HTML report is written. With ``--desktop`` it runs in the desktop window, on the display in
``DISPLAY`` (Xvfb in a lab), rather than the daemon. The row records each phase's time, the findings, and every
0.2 s the memory and processor time of ZAP's process group: the JVM, and the Rust programs it starts
(``wirezap-js-calls``), each kind apart and both together.
"""

import argparse
from collections import Counter, defaultdict
from contextlib import suppress
from datetime import datetime, timezone
from http.client import HTTPException
import json
import os
from pathlib import Path
import re
import shutil
import sys
from tempfile import TemporaryDirectory
import threading
import time
from urllib.parse import urlsplit
import uuid

from fixture_wirezap_appbench import SEED, SESSION_COOKIE, app_site, coverage, crawlable, summary
from fixture_wirezap_appbench_cases import CATEGORIES, CLASSES, alert_class, rule_id, uncovered
from live_wirezap_spider_discovery import ZapApiError, _stop_daemon, configure_context, launch_daemon, unwrap, \
    wait_for_api

RECORD = "appbench"
ENGINES = ("spider", "ajax", "client", "adaptive", "adaptive-changes", "adaptive-browser")
# The Adaptive Spider's arms: its default (read-only), sending changes as the other spiders do, and that with its
# own Chrome.
ADAPTIVE = {"adaptive": ("readOnly", False), "adaptive-changes": ("readAndChange", False),
            "adaptive-browser": ("readAndChange", True)}
# Rules that only prepare others: the persistent XSS rule needs its prime and spider rules.
HELPER_RULES = (40016, 40017)
DOM_RULES = (230000, 40026)
# An alert of the first class on a bug of a second names that bug under a neighbouring class: a stored XSS whose
# page shows the input right after it is sent is also a reflected one; a header injection lets the attacker
# write the page; an XSS payload that runs in the browser also runs through a DOM sink; a redirect to any URL
# runs a javascript: one; and an injection into XPath, LDAP or a MongoDB filter answers a SQL rule's probes as
# an injection into SQL would.
NEIGHBOURS = {"xss-reflected": ("xss-stored", "crlf-injection", "dom-xss", "open-redirect"),
              "xss-stored": ("xss-reflected",),
              "sqli": ("nosqli", "xpath-injection", "ldap-injection"),
              "nosqli": ("sqli", "xpath-injection", "ldap-injection")}
# ZAP's callback server names the machine's network address in its payloads by default; the site, on loopback
# only, can reach it at 127.0.0.1.
OAST = ("oast.callback.localaddr=127.0.0.1", "oast.callback.remoteaddr=127.0.0.1")


def _param(name):
    """A parameter name as the case knows it: a JSON or XML path's last part."""
    return re.split(r"[./\[\]]+", (name or "").strip("[]"))[-1] if name else ""


def score(cases, alerts, bases):
    """Score alerts against the cases; ``bases`` maps each host of the site to its base URL."""
    hosts = {urlsplit(base)[:2]: host for host, base in bases.items()}
    by_class = defaultdict(list)
    for case in cases:
        by_class[case.cls].append(case)
    exempt_at = defaultdict(set)
    vulnerable_at = defaultdict(set)
    for case in cases:
        for path in case.alert_paths:
            exempt_at[(case.host, path)] |= case.exempt
            if case.vulnerable:
                vulnerable_at[(case.host, path)].add(case.cls)
    detected, false_keys, exempt, reclassified, unscored = defaultdict(set), {}, set(), set(), Counter()
    for alert in alerts:
        try:
            plugin = int(alert.get("pluginId", alert.get("pluginid")))
        except (TypeError, ValueError):
            continue
        cls = alert_class(plugin, alert.get("alertRef"))
        url = urlsplit(alert.get("url", alert.get("uri", "")))
        host = hosts.get(url[:2])
        if cls is None or host is None:
            unscored[str(plugin)] += 1
            continue
        path, param = (url.path or "/"), _param(alert.get("param"))
        where = (host + ":" if host else "") + path
        owners = [case for case in by_class[cls] if case.host == host and case.matches(path)]
        if not owners:
            # A prefix case (a file a rule asks for) owns any alert below it; an exact one only its own paths.
            if cls in exempt_at.get((host, path), ()):
                exempt.add((cls, where))
            elif any(other in vulnerable_at.get((host, path), ()) for other in NEIGHBOURS.get(cls, ())):
                reclassified.add((cls, where))
            else:
                false_keys.setdefault((cls, where, param), ("elsewhere", None))
            continue
        hit = False
        for case in owners:
            named = case.scored_params()
            if named != (None,) and param not in named:
                continue
            if case.vulnerable:
                detected[case.id].add(plugin)
                hit = True
        if hit:
            continue
        if any(cls in case.exempt for case in owners):
            exempt.add((cls, where))
            continue
        vulnerable = [case for case in owners if case.vulnerable]
        if vulnerable:
            false_keys.setdefault((cls, where, param), ("parameter", vulnerable[0]))
        else:
            false_keys.setdefault((cls, where, param), (owners[0].kind, owners[0]))
    return _metrics(cases, detected, false_keys, exempt, reclassified, unscored)


def _metrics(cases, detected, false_keys, exempt, reclassified, unscored):
    seeded = [case for case in cases if case.vulnerable]

    def metrics(names):
        truth = [case for case in seeded if case.cls in names]
        hits = sum(case.id in detected for case in truth)
        false = [kind for (cls, _, _), (kind, _) in false_keys.items() if cls in names]
        result = {"seeded": len(truth), "detected": hits, "missed": len(truth) - hits,
                  "false_positives": len(false), "false_by_kind": dict(sorted(Counter(false).items())),
                  "negatives": sum(not case.vulnerable for case in cases if case.cls in names)}
        result["recall"] = round(hits / len(truth), 3) if truth else None
        result["precision"] = round(hits / (hits + len(false)), 3) if hits + len(false) else None
        return result

    classes = sorted({case.cls for case in cases})
    categories = {category: metrics({c for c in classes if CLASSES[c][0] == category}) for category in CATEGORIES}

    def label(key, value):
        cls, path, param = key
        kind, case = value
        where = f"{kind} {case.variant} {case.id}" if case is not None else kind
        return f"{cls} {path}" + (f" {param}" if param else "") + f" ({where})"
    return {
        "totals": metrics(set(classes)),
        "covered_totals": metrics({c for c in classes if not uncovered(c)}),
        "categories": categories,
        "classes": {name: metrics({name}) for name in classes},
        "detected": {case_id: sorted(rules) for case_id, rules in sorted(detected.items())},
        "missed": sorted(case.id for case in seeded if case.id not in detected),
        "false_positives": sorted(label(k, v) for k, v in false_keys.items()),
        "exempt": sorted(f"{cls} {path}" for cls, path in exempt),
        "reclassified": sorted(f"{cls} {path}" for cls, path in reclassified),
        "unscored_alerts": dict(sorted(unscored.items(), key=lambda item: int(item[0]))),
    }


def scored_rules():
    """Every scan rule ID the scored classes name, with the helpers the persistent XSS rule needs."""
    rules = {rule_id(rule) for _, ids, _ in CLASSES.values() for rule in ids}
    return sorted(r for r in rules if r < 200000 or r == 230000) + list(HELPER_RULES)


def _policy(api, name, *, dom):
    """A policy of the scored active rules the installation has; returns (enabled, wanted but missing)."""
    api.call("ascan", "action", "addScanPolicy", scanPolicyName=name, alertThreshold="MEDIUM", attackStrength="MEDIUM")
    api.call("ascan", "action", "disableAllScanners", scanPolicyName=name)
    known = {int(s["id"]) for s in unwrap(api.call("ascan", "view", "scanners", scanPolicyName=name), "scanners") or []
             if isinstance(s, dict)}
    passive = {int(s["id"]) for s in unwrap(api.call("pscan", "view", "scanners"), "scanners") or []
               if isinstance(s, dict)}
    wanted = [r for r in scored_rules() if dom or r not in DOM_RULES]
    enabled = sorted({r for r in wanted if r in known})
    missing = sorted({r for r in wanted if r not in known and r not in passive})
    api.call("ascan", "action", "enableScanners", ids=",".join(map(str, enabled)), scanPolicyName=name)
    for rule in enabled:
        api.call("ascan", "action", "setScannerAttackStrength", id=str(rule), attackStrength="MEDIUM",
                 scanPolicyName=name)
        api.call("ascan", "action", "setScannerAlertThreshold", id=str(rule), alertThreshold="MEDIUM",
                 scanPolicyName=name)
    return enabled, missing, sorted(passive)


def _wait_passive(api, deadline):
    while time.monotonic() < deadline:
        if int(unwrap(api.call("pscan", "view", "recordsToScan"), "recordsToScan")) == 0:
            return True
        time.sleep(1)
    return False


def _rule_progress(api, scan):
    rules = {}
    for host in unwrap(api.call("ascan", "view", "scanProgress", scanId=scan), "scanProgress") or []:
        if not isinstance(host, dict) or "HostProcess" not in host:
            continue
        for entry in host["HostProcess"]:
            fields = entry.get("Plugin", entry) if isinstance(entry, dict) else entry
            if isinstance(fields, list) and len(fields) >= 7:
                name, rule, _, status, millis, requests, alerts = fields[:7]
                rules[str(rule)] = {"name": name, "status": status, "seconds": round(int(millis) / 1000, 1),
                                    "requests": int(requests), "alerts": int(alerts)}
    return rules


def browser_config(browser, chrome):
    """ZAP options for the browser that the browser spiders and the DOM rules drive."""
    if browser is None:
        return []
    browser_id = "chrome-headless" if chrome else "firefox-headless"
    options = [f"ptk.activescan.browserId={browser_id}", f"rules.domxss.browserid={browser_id}",
               f"ajaxSpider.browserId={browser_id}"]
    if chrome:
        options.append(f"selenium.chromeBinary={browser}")
        if os.geteuid() == 0:
            options += ["selenium.chromeArgs.arg(0).argument=--no-sandbox", "selenium.chromeArgs.arg(0).enabled=true"]
    else:
        options.append(f"selenium.firefoxBinary={browser}")
    return options


def _daemon(installation, work, config, out, desktop=False):
    process, api = launch_daemon(installation, work, stdout=out, config=config, desktop=desktop)
    if not wait_for_api(api, process, time.monotonic() + 180):
        _stop_daemon(process, api)
        raise RuntimeError("api_unavailable")
    return process, api


def _context(api, site):
    """A context of every host of the site, without the sign-out page."""
    return configure_context(api, "acme", [re.escape(base) + "(?:/.*)?" for base in site.bases.values()],
                             exclude=[re.escape(site.base + "/signout") + "(?:[?#].*)?"])


def seed_requests(site, session):
    """The raw requests that put every entry in the Sites tree: each case's own, its pages, and the mounts."""
    requests, seen = [], set()

    def add(outgoing, host=""):
        key = (host, outgoing.method, outgoing.target)
        if key not in seen or outgoing.method != "GET":
            seen.add(key)
            requests.append((host, outgoing.raw(site.netloc(host))))
    from fixture_wirezap_appbench_kit import Outgoing
    get = lambda target, member=False: Outgoing("GET", target, (("Accept", "*/*"),) + (  # noqa: E731
        (("Cookie", f"{SESSION_COOKIE}={session}"),) if member else ()), b"")
    for host in site.catalog.hosts:
        add(get("/"), host)
    for case in site.cases:
        if case.mechanism == "probe":
            add(get(case.path), case.host)
            if case.cls == "backup-file":
                add(get(case.alert_prefixes[0]), case.host)
            continue
        add(site.outgoing(case, session=session if case.member else None))
        if case.cls in ("xss-stored", "template-injection"):
            for related in case.related:
                add(get(related, case.member))
    return requests


def measure_detection(installation, *, seed=SEED, copies=None, browser=None, chrome=False, threads=6,
                      scan_minutes=90, config=(), label="", keep=None):
    started = time.monotonic()
    row = {"record": RECORD, **_identity(), "mode": "detect", "label": label, "seed": seed, "copies": copies, "threads": threads,
           "scan_minutes": scan_minutes, "config": sorted(config), "dom_rules": browser is not None,
           "browser": ("chrome" if chrome else "firefox") if browser else None}
    settings = [f"scanner.threadPerHost={threads}", f"scanner.maxScanDurationInMins={scan_minutes}",
                "alert.systemicLimit=0", *OAST, *browser_config(browser, chrome), *config]
    with app_site(seed, copies) as site, TemporaryDirectory() as tmp:
        work = Path(tmp)
        row["catalog"] = summary(site.catalog)
        with (work / "zap.out").open("wb") as out:
            try:
                process, api = _daemon(installation, work, settings, out)
            except RuntimeError as error:
                return {**row, "status": "incomplete", "reason": str(error)}
            try:
                row["version"] = unwrap(api.call("core", "view", "version"), "version")
                context = _context(api, site)
                session = site.app.issue_session("ada@acme.test")
                requests = seed_requests(site, session)
                seeded_at = time.monotonic()
                failures = 0
                for _, raw in requests:
                    try:
                        api.call("core", "action", "sendRequest", request=raw.decode("latin-1"),
                                 followRedirects="false")
                    except ZapApiError:
                        failures += 1
                row.update(seed_requests=len(requests), seed_failures=failures,
                           seed_seconds=round(time.monotonic() - seeded_at, 1))
                row["passive_done"] = _wait_passive(api, time.monotonic() + 600)
                enabled, missing, passive = _policy(api, "appbench", dom=browser is not None)
                row.update(rules_enabled=enabled, rules_missing=missing, passive_rules=passive)
                mark = site.mark()
                scan_started = time.monotonic()
                scan = str(unwrap(api.call("ascan", "action", "scan", recurse="true", contextId=context,
                                           scanPolicyName="appbench"), "scan"))
                deadline = time.monotonic() + 60 * scan_minutes + 300
                finished = False
                while time.monotonic() < deadline and process.poll() is None:
                    if int(unwrap(api.call("ascan", "view", "status", scanId=scan), "status")) >= 100:
                        finished = True
                        break
                    time.sleep(2)
                row["scan_seconds"] = round(time.monotonic() - scan_started, 1)
                row["scan_finished"] = finished
                row["rule_progress"] = _rule_progress(api, scan)
                row["scan_requests"] = sum(r["requests"] for r in row["rule_progress"].values())
                row["origin_requests"] = len(site.since(mark))
                _wait_passive(api, time.monotonic() + 300)
                alerts = unwrap(api.call("alert", "view", "alerts", start="0", count="1000000"), "alerts")
            except (OSError, HTTPException, ZapApiError, ValueError, KeyError, TypeError) as error:
                print(f"appbench: {error!r}", file=sys.stderr)
                return {**row, "status": "incomplete", "reason": repr(error)[:300],
                        "exit_code": _stop_daemon(process, api)}
            row["exit_code"] = _stop_daemon(process, api)
        if keep is not None:
            keep.mkdir(parents=True, exist_ok=True)
            stem = f"detect-{label or 'run'}-{int(time.time())}"
            (keep / f"{stem}-alerts.json").write_text(json.dumps(alerts), encoding="utf-8")
            shutil.copyfile(work / "zap.out", keep / f"{stem}-zap.out")
        row["alerts"] = len(alerts)
        row.update(score(site.cases, alerts, site.bases))
    row["elapsed_seconds"] = round(time.monotonic() - started)
    row["status"] = "measured" if row["scan_finished"] and not row["seed_failures"] else "incomplete"
    if row["status"] != "measured":
        row["reason"] = "scan_unfinished" if not row["scan_finished"] else "seed_failures"
    return row


def _crawl(api, process, engine, site, context, minutes, browser_id):
    """Run one engine; return how it stopped."""
    start = site.base + "/"
    deadline = time.monotonic() + 60 * minutes + 120
    if engine == "spider":
        scan = str(unwrap(api.call("spider", "action", "scan", url=start, contextName="acme", recurse="true"), "scan"))
        view = lambda: int(unwrap(api.call("spider", "view", "status", scanId=scan), "status")) >= 100  # noqa: E731
        stop = lambda: api.call("spider", "action", "stop", scanId=scan)  # noqa: E731
    elif engine == "ajax":
        api.call("ajaxSpider", "action", "scan", url=start, contextName="acme", inScope="true")
        view = lambda: unwrap(api.call("ajaxSpider", "view", "status"), "status") == "stopped"  # noqa: E731
        stop = lambda: api.call("ajaxSpider", "action", "stop")  # noqa: E731
    elif engine == "client":
        scan = str(unwrap(api.call("clientSpider", "action", "scan", url=start, contextName="acme",
                                   browser=browser_id, numberOfBrowsers="2"), "scan"))
        view = lambda: int(unwrap(api.call("clientSpider", "view", "status", scanId=scan), "status")) >= 100  # noqa: E731
        stop = lambda: api.call("clientSpider", "action", "stop", scanId=scan)  # noqa: E731
    elif engine in ADAPTIVE:
        action_mode, with_browser = ADAPTIVE[engine]
        scan = str(unwrap(api.call("adaptiveSpider", "action", "scan", url=start, contextName="acme", guest="true",
                                   maxDuration=str(minutes), actionMode=action_mode,
                                   **({"browser": "true"} if with_browser else {})), "scan"))
        view = lambda: unwrap(api.call("adaptiveSpider", "view", "scanState", scanId=scan)).get(  # noqa: E731
            "state") in ("FINISHED", "STOPPED")
        stop = lambda: api.call("adaptiveSpider", "action", "stop", scanId=scan)  # noqa: E731
    else:
        raise ValueError(engine)
    limit = time.monotonic() + 60 * minutes
    stopped = False
    while time.monotonic() < deadline and process.poll() is None:
        if view():
            # A spider that ends because the runner stopped it at the limit did not finish.
            return "time_limit" if stopped else "finished"
        if time.monotonic() > limit:
            with suppress(OSError, HTTPException, ZapApiError, ValueError):
                stop()
            stopped = True
            limit = deadline
        time.sleep(1)
    return "time_limit" if process.poll() is None else "process_exit"


def _identity():
    """What tells one run from another, so a summary can refuse a run recorded twice."""
    return {"run_id": uuid.uuid4().hex, "started": datetime.now(timezone.utc).isoformat(timespec="seconds")}


def measure_crawl(installation, engine, *, seed=SEED, copies=None, browser=None, chrome=False, minutes=5,
                  signed_in=True, config=(), label="", keep=None):
    started = time.monotonic()
    browser_id = "chrome-headless" if chrome else "firefox-headless"
    row = {"record": RECORD, **_identity(), "mode": "crawl", "engine": engine, "label": label, "seed": seed, "copies": copies,
           "minutes": minutes, "signed_in": signed_in, "config": sorted(config),
           "browser": None if engine == "spider" or engine in ADAPTIVE and not ADAPTIVE[engine][1]
           else ("chrome" if chrome else "firefox")}
    if engine in ADAPTIVE:
        row["action_mode"] = ADAPTIVE[engine][0]
    if (engine in ("ajax", "client") or row["browser"]) and browser is None:
        return {**row, "status": "incomplete", "reason": "no_browser"}
    if engine == "adaptive-browser" and not chrome:
        return {**row, "status": "incomplete", "reason": "the Adaptive Spider's browser is Chrome: pass --chrome"}
    adaptive_browser = ["adaptiveSpider.browser.byDefault=true", f"adaptiveSpider.browser.path={browser}",
                        "adaptiveSpider.browser.allowNoSandbox=true"] if engine == "adaptive-browser" else []
    settings = [f"spider.maxDuration={minutes}", f"ajaxSpider.maxDuration={minutes}", *OAST,
                *browser_config(browser, chrome), *adaptive_browser, *config]
    with app_site(seed, copies) as site, TemporaryDirectory() as tmp:
        work = Path(tmp)
        with (work / "zap.out").open("wb") as out:
            try:
                process, api = _daemon(installation, work, settings, out)
            except RuntimeError as error:
                return {**row, "status": "incomplete", "reason": str(error)}
            try:
                row["version"] = unwrap(api.call("core", "view", "version"), "version")
                context = _context(api, site)
                if signed_in:
                    session = site.app.issue_session("ada@acme.test")
                    api.call("replacer", "action", "addRule", description="appbench session", enabled="true",
                             matchType="REQ_HEADER", matchRegex="false", matchString="Cookie",
                             replacement=f"{SESSION_COOKIE}={session}", initiators="")
                mark = site.mark()
                crawl_started = time.monotonic()
                row["runner_stop"] = _crawl(api, process, engine, site, context, minutes, browser_id)
                row["crawl_seconds"] = round(time.monotonic() - crawl_started, 1)
            except (OSError, HTTPException, ZapApiError, ValueError, KeyError, TypeError, AttributeError) as error:
                print(f"appbench: {error!r}", file=sys.stderr)
                return {**row, "status": "incomplete", "reason": repr(error)[:300],
                        "exit_code": _stop_daemon(process, api)}
            row["exit_code"] = _stop_daemon(process, api)
        arrivals = site.since(mark)
        if keep is not None:
            keep.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(work / "zap.out", keep / f"crawl-{engine}-{label or 'run'}-{int(time.time())}-zap.out")
        row["origin_requests"] = len(arrivals)
        row["signed_in_requests"] = sum(a.member for a in arrivals)
        row["coverage"] = coverage(site.cases, arrivals)
        row["entries"] = len(crawlable(site.cases))
    row["elapsed_seconds"] = round(time.monotonic() - started)
    row["status"] = "measured" if row["runner_stop"] in ("finished", "time_limit") else "incomplete"
    return row


class GroupWatch:
    """Samples the memory and processor time of a process group every ``interval`` seconds, by kind.

    ZAP starts as a group of its own, so the group is its JVM and the programs the JVM starts. A process is
    ``rust`` when it runs ``wirezap-js-calls``, ``java`` for the JVM, and ``other`` for the rest (the shell that
    started the JVM execs it). Peaks are of the resident set summed over the kind's live processes at one sample;
    processor time is each process's own user and system time, as last seen."""

    KINDS = ("java", "rust", "other")

    def __init__(self, group, interval=0.2, proc=Path("/proc")):
        self.group, self.interval, self.proc = group, interval, proc
        self.peaks = {kind: 0 for kind in (*self.KINDS, "combined")}
        self.cpu = {}
        self.most_rust = 0
        self.samples = 0
        self._ticks = os.sysconf("SC_CLK_TCK")
        self._page = os.sysconf("SC_PAGE_SIZE")
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="appbench-watch", daemon=True)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *_):
        self._stop.set()
        self._thread.join()
        self.sample()

    def _run(self):
        while not self._stop.wait(self.interval):
            self.sample()

    def sample(self):
        resident = {kind: 0 for kind in self.KINDS}
        rust = 0
        for entry in self.proc.iterdir() if self.proc.is_dir() else ():
            if not entry.name.isdigit():
                continue
            try:
                stat = (entry / "stat").read_text(encoding="ascii", errors="replace")
                fields = stat[stat.rindex(")") + 2:].split()
                if int(fields[2]) != self.group:
                    continue
                name = stat[stat.index("(") + 1:stat.rindex(")")]
                kind = "rust" if name.startswith("wirezap-js-cal") else "java" if name == "java" else "other"
                pages = int((entry / "statm").read_text(encoding="ascii").split()[1])
            except (OSError, ValueError, IndexError):
                continue
            resident[kind] += pages * self._page
            rust += kind == "rust"
            # utime and stime: the 14th and 15th fields of stat, the 12th and 13th after the state.
            self.cpu[int(entry.name)] = (kind, (int(fields[11]) + int(fields[12])) / self._ticks)
        for kind in self.KINDS:
            self.peaks[kind] = max(self.peaks[kind], resident[kind])
        self.peaks["combined"] = max(self.peaks["combined"], sum(resident.values()))
        self.most_rust = max(self.most_rust, rust)
        self.samples += 1

    def result(self):
        mib = lambda n: round(n / (1 << 20), 1)  # noqa: E731
        seconds = {kind: round(sum(s for k, s in self.cpu.values() if k == kind), 1) for kind in self.KINDS}
        return {"peak_mib": {kind: mib(value) for kind, value in self.peaks.items()},
                "cpu_seconds": {**seconds, "combined": round(sum(seconds.values()), 1)},
                "rust_processes_at_once": self.most_rust, "samples": self.samples}


def _java_peak_mib(group, proc=Path("/proc")):
    """The JVM's own peak resident set (VmHWM), which sampling can miss the top of, in MiB."""
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        with suppress(OSError, ValueError, IndexError):
            stat = (entry / "stat").read_text(encoding="ascii", errors="replace")
            if int(stat[stat.rindex(")") + 2:].split()[2]) == group and "(java)" in stat:
                for line in (entry / "status").read_text(encoding="ascii").splitlines():
                    if line.startswith("VmHWM:"):
                        return round(int(line.split()[1]) / 1024, 1)
    return None


def measure_assessment(installation, *, engine="adaptive-changes", desktop=False, seed=SEED, copies=None,
                       threads=6, scan_minutes=90, minutes=5, config=(), label="", keep=None):
    started = time.monotonic()
    row = {"record": RECORD, **_identity(), "mode": "assess", "engine": engine, "desktop": desktop, "label": label,
           "seed": seed, "copies": copies, "threads": threads, "scan_minutes": scan_minutes, "minutes": minutes,
           "config": sorted(config)}
    if engine not in ("spider", *ADAPTIVE) or engine == "adaptive-browser":
        return {**row, "status": "incomplete", "reason": "an assessment crawls without a browser"}
    if desktop and not os.environ.get("DISPLAY"):
        return {**row, "status": "incomplete", "reason": "the desktop needs a display: set DISPLAY"}
    settings = [f"scanner.threadPerHost={threads}", f"scanner.maxScanDurationInMins={scan_minutes}",
                f"spider.maxDuration={minutes}", "alert.systemicLimit=0", *OAST,
                *(("database.newsessionprompt=false", "start.checkAddonUpdates=false") if desktop else ()),
                *config]
    with app_site(seed, copies) as site, TemporaryDirectory() as tmp:
        work = Path(tmp)
        with (work / "zap.out").open("wb") as out:
            launched = time.monotonic()
            try:
                process, api = _daemon(installation, work, settings, out, desktop=desktop)
            except RuntimeError as error:
                return {**row, "status": "incomplete", "reason": str(error)}
            phases = {"start": round(time.monotonic() - launched, 1)}
            try:
                with GroupWatch(process.pid) as watch:
                    row["version"] = unwrap(api.call("core", "view", "version"), "version")
                    context = _context(api, site)
                    session = site.app.issue_session("ada@acme.test")
                    api.call("replacer", "action", "addRule", description="appbench session", enabled="true",
                             matchType="REQ_HEADER", matchRegex="false", matchString="Cookie",
                             replacement=f"{SESSION_COOKIE}={session}", initiators="")
                    mark = site.mark()
                    began = time.monotonic()
                    row["runner_stop"] = _crawl(api, process, engine, site, context, minutes, None)
                    phases["crawl"] = round(time.monotonic() - began, 1)
                    crawled = site.since(mark)
                    row["coverage"] = coverage(site.cases, crawled)
                    row["entries"] = len(crawlable(site.cases))
                    row["crawl_requests"] = len(crawled)
                    began = time.monotonic()
                    row["passive_done"] = _wait_passive(api, time.monotonic() + 600)
                    phases["passive"] = round(time.monotonic() - began, 1)
                    enabled, missing, _ = _policy(api, "appbench", dom=False)
                    row.update(rules_enabled=enabled, rules_missing=missing)
                    mark = site.mark()
                    began = time.monotonic()
                    scan = str(unwrap(api.call("ascan", "action", "scan", recurse="true", contextId=context,
                                               scanPolicyName="appbench"), "scan"))
                    deadline = time.monotonic() + 60 * scan_minutes + 300
                    finished = False
                    while time.monotonic() < deadline and process.poll() is None:
                        if int(unwrap(api.call("ascan", "view", "status", scanId=scan), "status")) >= 100:
                            finished = True
                            break
                        time.sleep(1)
                    phases["active"] = round(time.monotonic() - began, 1)
                    row["scan_finished"] = finished
                    row["scan_requests"] = len(site.since(mark))
                    began = time.monotonic()
                    _wait_passive(api, time.monotonic() + 300)
                    alerts = unwrap(api.call("alert", "view", "alerts", start="0", count="1000000"), "alerts")
                    report = work / "report"
                    report.mkdir()
                    api.call("reports", "action", "generate", title="Acme Workspace", template="traditional-html",
                             reportDir=str(report), reportFileName="assessment.html")
                    row["report_bytes"] = sum(f.stat().st_size for f in report.rglob("*") if f.is_file())
                    phases["report"] = round(time.monotonic() - began, 1)
                    row["java_vmhwm_mib"] = _java_peak_mib(process.pid)
                row["resources"] = watch.result()
            except (OSError, HTTPException, ZapApiError, ValueError, KeyError, TypeError, AttributeError) as error:
                print(f"appbench: {error!r}", file=sys.stderr)
                return {**row, "status": "incomplete", "reason": repr(error)[:300],
                        "exit_code": _stop_daemon(process, api)}
            row["exit_code"] = _stop_daemon(process, api)
        if keep is not None:
            keep.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(work / "zap.out", keep / f"assess-{label or 'run'}-{int(time.time())}-zap.out")
        row["alerts"] = len(alerts)
        row.update(score(site.cases, alerts, site.bases))
    phases["total"] = round(sum(phases.values()), 1)
    row["phase_seconds"] = phases
    row["elapsed_seconds"] = round(time.monotonic() - started)
    finished_crawl = row["runner_stop"] in ("finished", "time_limit")
    row["status"] = "measured" if finished_crawl and row["scan_finished"] and row["report_bytes"] else "incomplete"
    if row["status"] != "measured":
        row["reason"] = "scan_unfinished" if not row["scan_finished"] else "crawl_or_report"
    return row


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("installation", type=Path)
    parser.add_argument("--mode", choices=("detect", "crawl", "assess"), required=True)
    parser.add_argument("--desktop", action="store_true", help="assess in the desktop window, on DISPLAY")
    parser.add_argument("--engine", choices=ENGINES, action="append")
    parser.add_argument("--seed", type=int, default=SEED)
    parser.add_argument("--copies", type=int, choices=range(1, 6), metavar="1-5")
    parser.add_argument("--browser", type=Path, help="Firefox, or Chrome with --chrome, for the browser spiders "
                                                     "and the DOM rules")
    parser.add_argument("--chrome", action="store_true")
    parser.add_argument("--threads", type=int, choices=range(1, 33), default=6, metavar="1-32")
    parser.add_argument("--scan-minutes", type=int, choices=range(1, 241), default=90, metavar="1-240")
    parser.add_argument("--minutes", type=int, choices=range(1, 61), default=5, metavar="1-60")
    parser.add_argument("--anonymous", action="store_true", help="crawl without the signed-in session")
    parser.add_argument("--config", action="append", default=[], metavar="KEY=VALUE")
    parser.add_argument("--label", default="")
    parser.add_argument("--keep", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    if any("=" not in option for option in args.config):
        parser.error("--config takes KEY=VALUE")
    if os.environ.get("WIREZAP_LOOPBACK_NETNS") != os.readlink("/proc/self/ns/net"):
        parser.error("Run through tests/with_loopback_only.py.")
    browser = args.browser.resolve() if args.browser else None
    rows = []
    if args.mode == "detect":
        rows.append(measure_detection(args.installation.resolve(), seed=args.seed, copies=args.copies, browser=browser,
                                      chrome=args.chrome, threads=args.threads, scan_minutes=args.scan_minutes,
                                      config=tuple(args.config), label=args.label, keep=args.keep))
    elif args.mode == "assess":
        for engine in args.engine or ("adaptive-changes",):
            rows.append(measure_assessment(args.installation.resolve(), engine=engine, desktop=args.desktop,
                                           seed=args.seed, copies=args.copies, threads=args.threads,
                                           scan_minutes=args.scan_minutes, minutes=args.minutes,
                                           config=tuple(args.config), label=args.label, keep=args.keep))
    else:
        for engine in args.engine or ("spider",):
            rows.append(measure_crawl(args.installation.resolve(), engine, seed=args.seed, copies=args.copies,
                                      browser=browser, chrome=args.chrome, minutes=args.minutes,
                                      signed_in=not args.anonymous, config=tuple(args.config), label=args.label,
                                      keep=args.keep))
    for row in rows:
        line = json.dumps(row, sort_keys=True)
        print(line, flush=True)
        if args.output is not None:
            with args.output.open("a", encoding="utf-8") as stream:
                stream.write(line + "\n")
    return int(any(row["status"] != "measured" for row in rows))


if __name__ == "__main__":
    sys.exit(main())
