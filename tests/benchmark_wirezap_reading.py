"""Compare three independent indexes with a receipt-based handoff on a public reading fixture."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory

from benchmark_wirezap_site_pair import job_progress
from evidence_wirezap_site_pair import EvidenceError, verified_observations
from fixture_wirezap_reading import LEAF_IDS, reading_body, reading_index, reading_site
from fixture_wirezap_site_pair import ROUTES
from live_wirezap_spider_discovery import fixture_spider_job, launch_fixture_plan, terminate_run
from score_wirezap_reading import ORDER, score_reading, validate_reading_round
from tools.wirezap.json_input import decode_json, read_bytes


ROUND_COUNT = 2


def qualify_readings(capture_path, site, arrivals):
    observed, _ = verified_observations(capture_path, site.base, arrivals)
    if "home" not in observed["http"] or observed["http"] - LEAF_IDS - {"home"}:
        raise EvidenceError("invalid_reading_inventory")
    counts = Counter()
    index_digest = hashlib.sha256(reading_index(site.completed)).hexdigest()
    for arrival in arrivals:
        if arrival.method != "GET" or arrival.status != 200:
            continue
        leaf = ROUTES.get(arrival.path)
        if leaf == "home" and arrival.body_sha256 != index_digest:
            raise EvidenceError("reading_index_mismatch")
        if leaf in LEAF_IDS:
            if arrival.body_sha256 != hashlib.sha256(reading_body(leaf)).hexdigest():
                raise EvidenceError("reading_edition_mismatch")
            counts[leaf] += 1
    verified = observed["http"] & LEAF_IDS
    if set(counts) != verified:
        raise EvidenceError("reading_receipt_mismatch")
    return verified, dict(counts)


def measure_reading(engine, completed, installation, firefox):
    with TemporaryDirectory() as tmp, reading_site(completed) as site:
        work = Path(tmp)
        plan = {
            "env": {"contexts": [{"name": "docs", "urls": [site.base]}], "parameters": {"failOnError": True}},
            "jobs": [
                fixture_spider_job(engine, site.base, native_ajax=engine == "spiderAjax"),
                {"type": "export", "parameters": {"type": "har", "source": "all", "context": "docs",
                                                  "fileName": str(work / "reading.har")}},
            ],
        }
        with (work / "runner.log").open("wb") as log:
            stop, code = launch_fixture_plan(plan, installation, firefox, work, 180, stdout=log, stderr=subprocess.STDOUT)
        arrivals = site.arrivals()
        trace = {"runner_stop": stop, "exit_code": code, "origin_requests": len(arrivals)}
        observation = {"status": "incomplete", "inherited": completed}
        if stop != "finished":
            trace["job_progress"] = job_progress(work / "runner.log", plan["jobs"])
            return observation, trace
        try:
            verified, counts = qualify_readings(work / "reading.har", site, arrivals)
        except EvidenceError as error:
            trace["evidence_error"] = str(error)
            trace["evidence_details"] = error.details
            return observation, trace
        observation.update(status="complete", verified=verified, successful_gets=counts)
        return observation, trace


def run_round(round_number, installation, native_installation, firefox, runs):
    completed = set()
    for index, engine in enumerate(ORDER):
        install = native_installation if engine == "spiderAjax" else installation
        lanes = ("baseline", "handoff") if (round_number - 1 + index) % 2 == 0 else ("handoff", "baseline")
        for lane in lanes:
            inherited = frozenset(completed) if lane == "handoff" else frozenset()
            observation, trace = measure_reading(engine, inherited, install, firefox)
            runs[lane, engine] = observation
            if lane == "handoff" and observation["status"] == "complete":
                completed.update(observation["verified"])
            print(json.dumps({"record": "reading_attempt", "round": round_number, "lane": lane, "engine": engine,
                              "inherited": sorted(inherited), "verified": sorted(observation.get("verified", ())),
                              "status": observation["status"], **trace}), flush=True)


def _passed_reading(rounds):
    return len(rounds) == ROUND_COUNT and all(
        r["comparison"].get("successful_leaf_gets_saved", 0) > 0
        and r["comparison"].get("cross_engine_revisits_saved", 0) > 0 for r in rounds
    )


def measure(args):
    if os.environ.get("WIREZAP_LOOPBACK_NETNS") != os.readlink("/proc/self/ns/net"):
        raise SystemExit("Run the reading fixture through tests/with_loopback_only.py.")
    runs = [{} for _ in range(ROUND_COUNT)]
    interrupted = 0
    with args.output.open("x", encoding="utf-8") as output:
        try:
            for index, observations in enumerate(runs, 1):
                run_round(index, args.installation.resolve(), args.native_installation.resolve(),
                          args.firefox.resolve(), observations)
        except KeyboardInterrupt as error:
            interrupted = 143 if error.args == (signal.SIGTERM,) else 130
        rounds = [score_reading(observations) for observations in runs]
        passed = _passed_reading(rounds)
        report = {"schema_version": 1, "rounds": rounds, "passed": passed}
        json.dump(report, output, indent=2, sort_keys=True)
        output.write("\n")
        print(json.dumps({"record": "reading_score", **report}, sort_keys=True), flush=True)
    return interrupted or int(not passed)


def summarize(path):
    with path.open("rb") as stream:
        report = decode_json(read_bytes(stream, 1024 * 1024))
    if not isinstance(report, dict) or type(report.get("schema_version")) is not int or report["schema_version"] != 1:
        raise ValueError("Unknown reading score format")
    rounds = report.get("rounds")
    if not isinstance(rounds, list) or len(rounds) != ROUND_COUNT:
        raise ValueError(f"Reading benchmark requires {ROUND_COUNT} rounds")
    for result in rounds:
        validate_reading_round(result)
    if report.get("passed") is not _passed_reading(rounds):
        raise ValueError("Recorded pass flag disagrees with reading benchmark acceptance")
    print("### Three-spider reading handoff\n")
    print("| Round | Independent page GETs | Handoff page GETs | GETs saved | Cross-engine revisits saved |")
    print("| --- | ---: | ---: | ---: | ---: |")
    for index, result in enumerate(rounds, 1):
        comparison = result["comparison"]
        if comparison["status"] == "complete":
            counts = [result["lanes"][lane]["successful_leaf_gets"] for lane in ("baseline", "handoff")]
            counts.append(comparison["successful_leaf_gets_saved"])
            counts.append(comparison["cross_engine_revisits_saved"])
            print(f"| {index} | {counts[0]} | {counts[1]} | {counts[2]} | {counts[3]} |")
        else:
            print(f"| {index} | — | — | Incomplete | — |")
    print("\nSavings require both groups to verify the same three public documents.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("measure")
    run.add_argument("installation", type=Path)
    run.add_argument("native_installation", type=Path)
    run.add_argument("firefox", type=Path)
    run.add_argument("output", type=Path)
    commands.add_parser("summarize").add_argument("score", type=Path)
    args = parser.parse_args()
    if args.command == "summarize":
        try:
            summarize(args.score)
        except (OSError, ValueError, RecursionError) as error:
            print(f"Could not summarize the reading benchmark: {error}", file=sys.stderr)
            return 1
        return 0
    return measure(args)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminate_run)
    raise SystemExit(main())
