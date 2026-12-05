"""Compare two packaged builds against the fixed local site in paired, fresh-profile runs."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import signal
from statistics import median
import subprocess
from tempfile import TemporaryDirectory
import time

from live_wirezap_har import REPO, SMOKE
from live_wirezap_spider_discovery import measure, terminate_run


ARMS = ("baseline", "candidate")
ENGINES = ("spider", "spiderClient")


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def install(archive, root):
    # Hash and extract the same private snapshot, even if the supplied path is replaced.
    snapshot = root.with_suffix(".tar.gz")
    shutil.copyfile(archive, snapshot)
    digest = sha256(snapshot)
    SMOKE["extract"](snapshot, root)
    snapshot.unlink()
    launcher, = root.glob("*/zap.sh")
    return launcher.parent, {"archive_sha256": digest, "distribution": launcher.parent.name}


def write_record(stream, kind, **fields):
    stream.write(json.dumps({"record": kind, **fields}, sort_keys=True) + "\n")
    stream.flush()


def compare(installations, firefox, pairs, stream):
    attempts = []
    interrupted = None
    block = [(engine, arm) for engine in ENGINES for arm in ARMS]
    for pair in range(1, pairs + 1):
        # Reverse the full block on the next pair to balance arm and engine order.
        order = block if pair % 2 else reversed(block)
        for engine, arm in order:
            started = time.monotonic()
            result = measure(engine, installations[arm], firefox)
            passed = result["fixture_status"] == "passed"
            row = {
                "pair": pair, "arm": arm, "engine": engine, "passed": passed,
                "server_pages": result["reached"], "get_requests": sum(result["requests"].values()),
                "gets_by_target": result["requests"], "exported_evidence": result["exported_evidence"],
                "wall_seconds": round(time.monotonic() - started, 3),
                "runner_stop": result["runner_stop"], "process_exit_code": result["process_exit_code"],
                "missing_required": result["missing_required"],
            }
            attempts.append(row)
            write_record(stream, "attempt", **row)
            if result["runner_stop"] in ("cancelled", "terminated"):
                interrupted = result["runner_stop"]
                break
        if interrupted:
            break

    passed = sum(row["passed"] for row in attempts)
    planned = pairs * len(ARMS) * len(ENGINES)
    complete = passed == planned
    summary = {"status": "complete" if complete else "incomplete", "planned": planned,
               "attempted": len(attempts), "passed": passed}
    if complete:
        deltas = {}
        for engine in ENGINES:
            matched = {(r["pair"], r["arm"]): r for r in attempts if r["engine"] == engine}
            page_deltas, request_deltas = [], []
            different_page_sets = 0
            for pair in range(1, pairs + 1):
                before, after = (matched[pair, arm] for arm in ARMS)
                page_deltas.append(len(after["server_pages"]) - len(before["server_pages"]))
                request_deltas.append(after["get_requests"] - before["get_requests"])
                different_page_sets += set(before["server_pages"]) != set(after["server_pages"])
            deltas[engine] = {"median_pages": median(page_deltas), "median_get_requests": median(request_deltas),
                              "pairs_with_different_pages": different_page_sets}
        summary["paired_candidate_minus_baseline"] = deltas
    write_record(stream, "summary", **summary)
    print(json.dumps(summary), flush=True)
    if interrupted:
        return 143 if interrupted == "terminated" else 130
    return 0 if complete else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path, help="baseline Linux distribution tar.gz")
    parser.add_argument("candidate", type=Path, help="candidate Linux distribution tar.gz")
    parser.add_argument("firefox", type=Path, help="installed Firefox executable")
    parser.add_argument("output", type=Path, help="new JSON Lines results file")
    parser.add_argument("--pairs", type=int, default=2, help="paired repetitions per engine (default 2)")
    args = parser.parse_args()
    if args.pairs < 1:
        parser.error("--pairs must be positive")
    namespace = Path("/proc/self/ns/net")
    if not namespace.is_symlink() or os.environ.get("WIREZAP_LOOPBACK_NETNS") != os.readlink(namespace):
        parser.error("run with tests/with_loopback_only.py")
    firefox = args.firefox.resolve(strict=True)
    browser = subprocess.run([str(firefox), "--version"], capture_output=True, text=True,
                             check=True, timeout=10).stdout.strip()
    java = Path(os.environ["JAVA_HOME"]) / "bin/java" if os.environ.get("JAVA_HOME") else "java"
    runtime = subprocess.run([java, "-version"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, check=True, timeout=10).stdout.strip()
    with args.output.open("x", encoding="utf-8") as stream, TemporaryDirectory() as temp:
        installations, builds = {}, {}
        for arm, archive in zip(ARMS, (args.baseline, args.candidate)):
            installations[arm], builds[arm] = install(archive, Path(temp) / arm)
        inputs = ("tests/live_wirezap_spider_discovery.py", "tests/benchmark_wirezap_spiders.py",
                  "tests/with_loopback_only.py", "tools/wirezap/har.py", "tools/wirezap/json_input.py")
        write_record(stream, "setup", schema_version=1, builds=builds, pairs=args.pairs,
                     browser=browser, java=runtime, python=platform.python_version(),
                     system=platform.platform(), files_sha256={name: sha256(REPO / name) for name in inputs})
        return compare(installations, firefox, args.pairs, stream)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminate_run)
    raise SystemExit(main())
