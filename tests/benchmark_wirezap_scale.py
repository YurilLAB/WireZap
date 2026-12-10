"""Measure how a packaged scan holds up as the workload grows: time, memory, proxy latency, coverage, findings.

A workload is N complete copies of the server edition of the detection corpus, each on its own origin with
its own state, scanned in one plan: a Traditional Spider job for each copy, the passive scan, an active scan
of the corpus's rules and a report. Each run records:

* the plan's run time and each job's time, from the plan's log;
* the resident memory of ZAP's Java process, sampled every second, at its peak and on average;
* proxy latency: a probe sends a request through ZAP's proxy every second to a separate origin outside the
  scan, and the run records the round trips while the plan runs;
* coverage: the share of each copy's case pages the scan requested;
* findings: precision and recall for each copy, and whether every copy found the same cases.

``measure`` appends one row per run; ``summarize`` prints a Markdown table. Run ``measure`` in a
loopback-only namespace::

    unshare --net -- python3 tests/with_loopback_only.py --inside "$(readlink /proc/self/ns/net)" \\
        python3 tests/benchmark_wirezap_scale.py measure <installation> <firefox> <rows.jsonl> --copies 1,2,4
"""

import argparse
from contextlib import ExitStack, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import socket
import sys
from tempfile import TemporaryDirectory
import threading
import time
import urllib.request

from benchmark_wirezap_detection_corpus import TEMPLATE, active_rules, observed, options, score, seed_template
from fixture_wirezap_detection_corpus import cases, corpus_site
from live_wirezap_spider_discovery import fixture_spider_job, launch_fixture_plan

EDITION = "server"
JOB_TIME = re.compile(r"Job (\S+) finished, time taken: (\d+):(\d\d):(\d\d)")


def plan(sites, output, *, spider_minutes=2, active_minutes=30, threads=6):
    """One plan over every copy: a spider job each, the passive scan, an active scan and the report."""
    context = {"name": "corpus", "urls": [site.base + "/" for site in sites],
               "includePaths": [re.escape(site.base) + "(?:/.*)?" for site in sites]}
    jobs = []
    for site in sites:
        spider = fixture_spider_job("spider", site.base, native_ajax=False)
        spider["parameters"].update(context="corpus", maxDuration=spider_minutes)
        jobs.append(spider)
    rules = [{"id": rule, "strength": "medium", "threshold": "medium"} for rule in active_rules(EDITION)]
    jobs += [
        {"type": "passiveScan-wait", "parameters": {"maxDuration": 10}},
        {"type": "activeScan", "parameters": {"context": "corpus", "maxScanDurationInMins": active_minutes,
                                              "threadPerHost": threads},
         "policyDefinition": {"defaultStrength": "medium", "defaultThreshold": "off", "rules": rules}},
        {"type": "passiveScan-wait", "parameters": {"maxDuration": 10}},
        {"type": "report", "parameters": {"template": TEMPLATE, "reportDir": str(output.parent),
                                          "reportFile": output.stem}},
    ]
    return {"env": {"contexts": [context], "parameters": {"failOnError": True}}, "jobs": jobs}


def job_seconds(log_text):
    """Seconds each kind of job took, summed over the plan, from its log."""
    seconds = {}
    for kind, hours, minutes, secs in JOB_TIME.findall(log_text):
        seconds[kind] = seconds.get(kind, 0) + int(hours) * 3600 + int(minutes) * 60 + int(secs)
    return seconds


def percentile(values, fraction):
    if not values:
        return None
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, max(0, round(fraction * (len(ordered) - 1))))]


def resident_kib(marker, proc=Path("/proc")):
    """The summed resident memory, in KiB, of Java processes whose command line holds the marker."""
    total = 0
    try:
        entries = list(proc.iterdir())
    except OSError:  # No /proc on this system.
        return 0
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            command = (entry / "cmdline").read_bytes().split(b"\0")
            if not command or b"java" not in os.path.basename(command[0]) or marker.encode() not in b" ".join(command):
                continue
            for line in (entry / "status").read_text().splitlines():
                if line.startswith("VmRSS:"):
                    total += int(line.split()[1])
        except (OSError, ValueError):
            continue
    return total


class _Probe(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", "2")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(b"ok")


@contextmanager
def sampling(marker, proxy_port, interval=1.0):
    """Sample ZAP's memory and probe its proxy until the block ends; yields the samples as they grow.

    A failed probe counts as an error only when a later probe succeeds: failures after the last answer are
    ZAP shutting down at the end of the plan, and refusals before the first answer are ZAP starting.
    """
    samples = {"memory_kib": [], "latency_ms": [], "probe_errors": 0, "failures_at_end": 0}
    failed_since_answer = [0]
    stop = threading.Event()
    probe = ThreadingHTTPServer(("127.0.0.1", 0), _Probe)
    probe.daemon_threads = True
    target = f"http://127.0.0.1:{probe.server_address[1]}/probe"
    # Every probe goes through ZAP's proxy. A ProxyHandler for it would still send a loopback target around the
    # proxy when NO_PROXY lists 127.0.0.1, as many containers do, so the request names the proxy itself, and
    # an empty ProxyHandler keeps the environment's proxy settings out.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def sample():
        answered = False
        while not stop.wait(interval):
            memory = resident_kib(marker)
            if memory:
                samples["memory_kib"].append(memory)
            started = time.perf_counter()
            request = urllib.request.Request(target)
            request.set_proxy(f"127.0.0.1:{proxy_port}", "http")
            try:
                with opener.open(request, timeout=10) as response:
                    response.read()
                samples["latency_ms"].append(round((time.perf_counter() - started) * 1000, 1))
                answered = True
                samples["probe_errors"] += failed_since_answer[0]
                failed_since_answer[0] = 0
            except OSError:
                if answered:
                    failed_since_answer[0] += 1

    workers = [threading.Thread(target=probe.serve_forever, daemon=True), threading.Thread(target=sample, daemon=True)]
    for worker in workers:
        worker.start()
    try:
        yield samples
    finally:
        stop.set()
        workers[1].join(timeout=15)
        samples["failures_at_end"] = failed_since_answer[0]
        probe.shutdown()
        probe.server_close()


def _free_port():
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        return reservation.getsockname()[1]


def coverage(site, pages):
    reached = {arrival.path for arrival in site.arrivals()}
    return round(len(pages & reached) / len(pages), 3) if pages else None


def measure(installation, browser, copies, *, config=(), threads=6, timeout=7200):
    pages = {case.page for case in cases(EDITION) if case.page}
    with ExitStack() as stack, TemporaryDirectory() as tmp:
        sites = [stack.enter_context(corpus_site(EDITION)) for _ in range(copies)]
        work = Path(tmp)
        output = work / "alerts.json"
        seed_template(work / "profile")
        proxy_port = _free_port()
        started = time.monotonic()
        with (work / "automation.log").open("wb") as log, sampling(str(work / "profile"), proxy_port) as samples:
            stop, code = launch_fixture_plan(
                plan(sites, output, threads=threads), installation, browser, work, timeout, stdout=log,
                config=options("firefox-headless", ("network.localServers.mainProxy.port=" + str(proxy_port),)
                               + tuple(config)))
        elapsed = time.monotonic() - started
        requests = sum(len(site.arrivals()) for site in sites)
        memory = samples["memory_kib"]
        latency = samples["latency_ms"]
        row = {"record": "scale", "copies": copies, "cases_per_copy": len(cases(EDITION)), "config": list(config),
               "runner_stop": stop, "exit_code": code, "elapsed_seconds": round(elapsed),
               "job_seconds": job_seconds((work / "automation.log").read_text(errors="replace")),
               "memory_mib": {"peak": round(max(memory) / 1024) if memory else None,
                              "mean": round(sum(memory) / len(memory) / 1024) if memory else None,
                              "samples": len(memory)},
               "proxy_latency_ms": {"p50": percentile(latency, 0.5), "p95": percentile(latency, 0.95),
                                    "max": max(latency) if latency else None, "probes": len(latency),
                                    "errors": samples["probe_errors"],
                                    "failures_at_end": samples["failures_at_end"]},
               "requests": requests, "requests_per_second": round(requests / elapsed, 1) if elapsed else None,
               "status": "incomplete"}
        if stop not in ("finished", "process_error") or code not in (0, 2) or not output.exists():
            return {**row, "reason": "runner_incomplete"}
        report = json.loads(output.read_text(encoding="utf-8"))
        per_copy = []
        for site in sites:
            found, _ = observed(report, site.base, EDITION)
            result = score(found, EDITION)
            per_copy.append({"coverage": coverage(site, pages), "detected": result["detected"],
                             "false_positives": len(result["false_positives"]),
                             "categories": {name: {"precision": m["precision"], "recall": m["recall"]}
                                            for name, m in result["categories"].items()}})
        row.update(status="measured", per_copy=per_copy,
                   same_findings_in_every_copy=len({tuple(copy["detected"]) for copy in per_copy}) == 1)
        return row


def summarize(rows):
    lines = ["| Copies | Cases | Seconds | Spider, active scan seconds | Peak, mean memory MiB | Proxy latency "
             "p50, p95, max ms | Requests a second | Coverage | Active recall | Same findings |",
             "| ---: | ---: | ---: | --- | --- | --- | ---: | --- | --- | --- |"]
    for row in rows:
        if row.get("status") != "measured":
            lines.append(f"| {row.get('copies')} | | {row.get('elapsed_seconds')} | {row.get('reason', 'incomplete')} "
                         "| | | | | | |")
            continue
        jobs = row["job_seconds"]
        memory = row["memory_mib"]
        latency = row["proxy_latency_ms"]
        coverages = sorted({copy["coverage"] for copy in row["per_copy"]})
        recalls = sorted({copy["categories"].get("active", {}).get("recall") for copy in row["per_copy"]},
                         key=lambda value: (value is None, value))
        lines.append(
            f"| {row['copies']} | {row['copies'] * row['cases_per_copy']} | {row['elapsed_seconds']} | "
            f"{jobs.get('spider')}, {jobs.get('activeScan')} | {memory['peak']}, {memory['mean']} | "
            f"{latency['p50']}, {latency['p95']}, {latency['max']} | {row['requests_per_second']} | "
            f"{', '.join(str(value) for value in coverages)} | {', '.join(str(value) for value in recalls)} | "
            f"{'yes' if row['same_findings_in_every_copy'] else 'no'} |")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("measure")
    run.add_argument("installation", type=Path)
    run.add_argument("browser", type=Path, help="installed Firefox executable")
    run.add_argument("output", type=Path, help="JSON lines file to append rows to")
    run.add_argument("--copies", default="1,2,4", help="comma-separated workload sizes")
    run.add_argument("--config", action="append", default=[], metavar="KEY=VALUE")
    run.add_argument("--threads", type=int, default=6, help="active scan threads per host")
    summary = commands.add_parser("summarize")
    summary.add_argument("rows", type=Path)
    args = parser.parse_args()
    if args.command == "summarize":
        rows = [json.loads(line) for line in args.rows.read_text(encoding="utf-8").splitlines() if line.strip()]
        print(summarize([row for row in rows if row.get("record") == "scale"]))
        return 0
    try:
        sizes = [int(value) for value in args.copies.split(",")]
    except ValueError:
        parser.error("copies must be whole numbers")
    if not sizes or not all(1 <= size <= 16 for size in sizes):
        parser.error("each workload must be 1 to 16 copies")
    if os.environ.get("WIREZAP_LOOPBACK_NETNS") != os.readlink("/proc/self/ns/net"):
        parser.error("Run through tests/with_loopback_only.py.")
    failed = False
    for size in sizes:
        row = measure(args.installation.resolve(), args.browser.resolve(), size, config=tuple(args.config),
                      threads=args.threads)
        line = json.dumps(row, sort_keys=True)
        print(line, flush=True)
        with args.output.open("a", encoding="utf-8") as stream:
            stream.write(line + "\n")
        failed |= row["status"] != "measured"
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
