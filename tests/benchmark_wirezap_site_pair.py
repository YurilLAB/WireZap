"""Compare independent spider observations on two fixed loopback sites."""

import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory

from evidence_wirezap_site_pair import EvidenceError, verified_observations
from fixture_wirezap_site_pair import FINDING_ROUTES, HELD_OUT, ROUTES, site_pair
from live_wirezap_spider_discovery import fixture_spider_job, launch_fixture_plan, terminate_run
from score_wirezap_site_pair import ENGINES, score_site_pair
from tools.wirezap.json_input import decode_json, read_bytes


def reported_header_alerts(path, base):
    """Read the pinned traditional-json report. Keep predictions independent of the answer key."""
    with path.open("rb") as stream:
        report = decode_json(read_bytes(stream, 4 * 1024 * 1024))
    if (not isinstance(report, dict)
            or not all(isinstance(report.get(k), str) and report[k].strip() for k in ("@version", "@programName"))
            or not isinstance(report.get("site"), list)):
        raise ValueError("Invalid passive report")
    urls = {base + path: route for path, route in ROUTES.items()}
    urls[base] = ROUTES["/"]
    found = set()
    for site in report["site"]:
        if not isinstance(site, dict) or not isinstance(site.get("alerts"), list):
            raise ValueError("Invalid passive site")
        if site.get("@name") not in (base, base + "/"):
            raise ValueError("Unexpected report origin")
        for alert in site["alerts"]:
            if not isinstance(alert, dict) or not isinstance(alert.get("pluginid"), str):
                raise ValueError("Invalid rule")
            if alert["pluginid"] != "10021":
                continue
            instances = alert.get("instances")
            if not isinstance(instances, list) or not instances or str(len(instances)) != str(alert.get("count")):
                raise ValueError("Invalid passive alert instances")
            for item in instances:
                if (not isinstance(item, dict) or not isinstance(item.get("uri"), str)
                        or not isinstance(item.get("method"), str) or not item["method"].strip()):
                    raise ValueError("Invalid passive alert instance")
                route = urls.get(item["uri"])
                if item["method"] == "GET" and route is not None and route not in HELD_OUT:
                    found.add(route)
    return found


def job_progress(path, jobs):
    """Expose only known job names and lifecycle events from the private process log."""
    expected = {f"Job {job['type']} {event}" for job in jobs for event in ("started", "finished")}
    seen = set()
    with path.open("rb") as stream:
        for line in stream:
            event = line.decode("utf-8", errors="replace").strip().split(", time:", 1)[0]
            if event in expected:
                seen.add(event)
    return sorted(seen)


def measure_site(engine, variant, installation, firefox):
    with TemporaryDirectory() as tmp, site_pair(variant) as site:
        work = Path(tmp)
        base = site.base
        plan = {
            "env": {"contexts": [{"name": "docs", "urls": [base]}], "parameters": {"failOnError": True}},
            "jobs": [
                {"type": "passiveScan-config", "parameters": {"scanOnlyInScope": True, "disableAllRules": True},
                 "rules": [{"id": 10021, "threshold": "Medium"}]},
                fixture_spider_job(engine, base, native_ajax=engine == "spiderAjax"),
                # The runner's wall deadline bounds this wait. A timed-out passive queue cannot pass.
                {"type": "passiveScan-wait", "parameters": {"maxDuration": 0}},
                {"type": "export", "parameters": {"type": "har", "source": "all", "context": "docs",
                                                 "fileName": str(work / "capture.har")}},
                {"type": "report", "sites": [base], "parameters": {"template": "traditional-json", "reportDir": str(work),
                                                 "reportFile": "passive.json", "displayReport": False}},
            ],
        }
        # Raw tool output can contain form data. Only the fixed score and stop labels are public.
        with (work / "runner.log").open("wb") as log:
            stop, code = launch_fixture_plan(plan, installation, firefox, work, 180,
                                             stdout=log, stderr=subprocess.STDOUT)
        arrivals = site.arrivals()
        trace = {"engine": engine, "variant": variant, "runner_stop": stop, "process_exit_code": code,
                 "server_exchanges": len(arrivals)}
        if stop != "finished":
            trace["job_progress"] = job_progress(work / "runner.log", plan["jobs"])
            return {"status": "incomplete"}, trace
        try:
            observed, missing_header = verified_observations(work / "capture.har", base, arrivals)
        except EvidenceError as error:
            trace["evidence_error"] = str(error)
            if error.details:
                trace["evidence_details"] = error.details
            return {"status": "incomplete"}, trace
        try:
            reported = reported_header_alerts(work / "passive.json", base)
        except (OSError, ValueError, RecursionError):
            trace["evidence_error"] = "invalid_passive_report"
            return {"status": "incomplete"}, trace
        if not reported <= observed["http"] or "home" not in observed["http"]:
            trace["evidence_error"] = "missing_corroborated_route"
            return {"status": "incomplete"}, trace
        trace["observed_header_omissions"] = sorted(missing_header)
        trace["passive_alert_routes"] = sorted(reported)
        observed["findings"].update(("nosniff-missing", route) for route in reported)
        return {"status": "complete", **observed}, trace


def acceptance_issues(scores):
    issues = [] if scores["status"] == "complete" else ["missing_run_evidence"]
    for variant, result in scores["variants"].items():
        team = result["team"]
        verified = [row for row in result["engines"].values() if row["status"] == "complete"]
        if any(row["control_arrivals"] for row in verified):
            issues.append(variant + "_unlinked_control_reached")
        if any(row["findings"]["fp"] for row in verified):
            issues.append(variant + "_unexpected_finding")
        if team["status"] != "complete":
            continue
        for metric in ("http", "documents"):
            for group, coverage in team[metric].items():
                if coverage["missed"]:
                    issues.append(f"{variant}_{group}_{metric}_incomplete")
        if variant == "bad" and team["findings"]["tp"] != len(FINDING_ROUTES):
            issues.append("bad_seed_not_detected")
    return issues


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("installation", type=Path, help="extracted default Linux distribution")
    parser.add_argument("native_installation", type=Path, help="test copy with pinned native AJAX added")
    parser.add_argument("firefox", type=Path)
    parser.add_argument("output", type=Path, help="new JSON score file")
    args = parser.parse_args()
    if os.environ.get("WIREZAP_LOOPBACK_NETNS") != os.readlink("/proc/self/ns/net"):
        parser.error("run through tests/with_loopback_only.py")
    runs, traces = {}, []
    interrupted = 0
    with args.output.open("x", encoding="utf-8") as output:
        try:
            for index, engine in enumerate(ENGINES):
                install = args.native_installation if engine == "spiderAjax" else args.installation
                variants = ("good", "bad") if index % 2 == 0 else ("bad", "good")
                for variant in variants:
                    observed, trace = measure_site(engine, variant, install.resolve(), args.firefox.resolve())
                    runs[variant, engine] = observed
                    traces.append(trace)
                    print(json.dumps({"record": "site_pair_attempt", **trace, "status": observed["status"]}), flush=True)
        except KeyboardInterrupt as exc:
            interrupted = 143 if exc.args == (signal.SIGTERM,) else 130
        scores = score_site_pair(ENGINES, runs)
        result = {"schema_version": 1, **scores, "runs": traces, "acceptance_issues": acceptance_issues(scores)}
        json.dump(result, output, sort_keys=True, indent=2)
        output.write("\n")
        print(json.dumps({"record": "site_pair_score", **result}, sort_keys=True), flush=True)
    return interrupted or int(bool(result["acceptance_issues"]))


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminate_run)
    raise SystemExit(main())
