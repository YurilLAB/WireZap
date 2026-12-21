"""Fail when the OWASP Benchmark scan regresses against the recorded baseline.

    check_wirezap_owasp_benchmark_gate.py <results.jsonl> <baseline.json>
    check_wirezap_owasp_benchmark_gate.py --write <results.jsonl> <baseline.json> [--note TEXT]
        [--known-from <earlier results.jsonl> ...]

The results are rows of ``benchmark_wirezap_owasp_benchmark.py``. The baseline lists, for each section and seeding,
the vulnerable tests every recorded run reported, the safe tests any recorded run reported, and the most false
positives one recorded run reported. ``--known-from`` adds the false positives of earlier recorded rounds of the same
section, whatever their seeding, and counts its rounds of the same seeding towards the most (rows of other records in
those files are skipped): SQL injection's boolean check reports a safe case now and then, among the same few, as other
tests change the table under it, and which safe cases those are does not depend on how the scan was seeded. A run regresses when it misses a
vulnerable test the baseline reports, reports a safe test the baseline does not list, reports more false positives
than the most a recorded round had, does not complete, or a section of the baseline has no run. Tests found or false positives gone since the baseline pass and are listed,
so the baseline can be raised with ``--write``.

The check prints a Markdown summary, suitable for a CI job summary, and exits 1 on a regression.
"""

import argparse
import json
from pathlib import Path
import sys

RECORD = "owasp_benchmark"


def read_rows(path):
    rows = []
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        row = json.loads(line)
        if not isinstance(row, dict) or row.get("record") != RECORD:
            raise ValueError(f"line {number} is not an OWASP Benchmark row")
        if not isinstance(row.get("section"), str) or not isinstance(row.get("seeding"), str):
            raise ValueError(f"line {number} has no section or seeding")
        rows.append(row)
    return rows


def _benchmark_rows(path):
    """The Benchmark rows of a file that may hold other records as well."""
    rows = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        row = json.loads(line) if line.strip() else None
        if isinstance(row, dict) and row.get("record") == RECORD and "section" in row and "seeding" in row:
            rows.append(row)
    return rows


def _key(row):
    return f"{row['section']}/{row['seeding']}"


def build_baseline(rows, note="", known=()):
    """Found = vulnerable tests every run reported; false positives = safe tests any run, or any known round of the
    same section, reported; the most false positives = the most one run, or one known round of the same seeding,
    reported."""
    runs = {}
    for row in rows:
        if row.get("status") != "measured":
            raise ValueError(f"a {_key(row)} run did not complete; record only complete runs")
        runs.setdefault(_key(row), []).append(row)
    earlier = {}
    section = {}
    for row in known:
        if row.get("status") != "measured":
            continue
        if _key(row) in runs:
            earlier.setdefault(_key(row), []).append(row)
        for key in runs:
            if key.split("/", 1)[0] == row["section"]:
                section.setdefault(key, []).append(row)
    baseline = {"note": note, "sections": {}}
    for key, measured in sorted(runs.items()):
        found = set.intersection(*(set(run["reported_vulnerable"]) for run in measured))
        baseline["sections"][key] = {
            "runs": len(measured), "tests": measured[0]["tests"],
            "vulnerable": measured[0]["true_positives"] + measured[0]["false_negatives"],
            "found": sorted(found),
            "flaky": sorted(set.union(*(set(run["reported_vulnerable"]) for run in measured)) - found),
            "false_positives": sorted(set().union(*(run["reported_safe"] for run in measured + section.get(key, [])))),
            "most_false_positives": max(len(run["reported_safe"]) for run in measured + earlier.get(key, [])),
            "known_rounds": len(section.get(key, [])),
            "least_score": min(run["score"] for run in measured)}
    return baseline


def check(rows, baseline):
    """``(passed, lines)``: a Markdown summary of each section against the baseline."""
    by_key = {}
    for row in rows:
        by_key.setdefault(_key(row), []).append(row)
    lines = ["## OWASP Benchmark", "",
             "| Section | Workers | Cases (baseline) | Found (baseline) | False positives (limit per run) "
             "| Score (baseline) | Requests | Verdict |",
             "| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |"]
    details = []
    passed = True
    for key in sorted(set(baseline["sections"]) | set(by_key)):
        expected = baseline["sections"].get(key)
        if expected is None:
            details.append(f"- {key}: not in the baseline (not gated)")
            continue
        runs = by_key.get(key, [])
        if not runs:
            passed = False
            lines.append(f"| {key} | | | | | | | no run |")
            details.append(f"- {key}: the baseline has this section and no run measured it")
            continue
        # The union of known cases across rounds can be larger than the limit on one round.
        limit = expected.get("most_false_positives", 0)
        for run in runs:
            problems = []
            if run.get("status") != "measured":
                problems.append(f"incomplete ({run.get('reason', run.get('status'))})")
                missed, unexpected, gained, gone = [], [], [], []
            else:
                reported = set(run["reported_vulnerable"])
                safe = set(run["reported_safe"])
                # A smaller fixture or inconsistent counters must not look like a clean run.
                counts = {"tests": expected["tests"], "true_positives": len(reported),
                          "false_negatives": expected["vulnerable"] - len(reported),
                          "false_positives": len(safe),
                          "true_negatives": expected["tests"] - expected["vulnerable"] - len(safe)}
                for field, total in counts.items():
                    if type(run.get(field)) is not int or run[field] != total or total < 0:
                        problems.append(f"{field} was {run.get(field)}, expected {total}")
                missed = sorted(set(expected["found"]) - reported)
                unexpected = sorted(safe - set(expected["false_positives"]))
                gained = sorted(reported - set(expected["found"]) - set(expected["flaky"]))
                gone = sorted(set(expected["false_positives"]) - safe)
                if missed:
                    problems.append(f"missed {len(missed)}: " + ", ".join(missed[:20]))
                if unexpected:
                    problems.append(f"new false positives {len(unexpected)}: " + ", ".join(unexpected[:20]))
                if len(safe) > limit:
                    problems.append(f"{len(safe)} false positives, more than any recorded round ({limit})")
            verdict = "regressed" if problems else "passed"
            passed &= not problems
            lines.append("| {} | {} | {} ({}) | {} ({}) | {} ({}) | {} ({}) | {} | {} |".format(
                key, run.get("threads", ""), run.get("tests", ""), expected["tests"],
                run.get("true_positives", ""), len(expected["found"]), run.get("false_positives", ""),
                limit, run.get("score", ""), expected["least_score"],
                run.get("scan_requests", ""), verdict))
            details += [f"- {key}: {p}" for p in problems]
            if gained:
                details.append(f"- {key}: found since the baseline: " + ", ".join(gained[:20]))
            if gone:
                details.append(f"- {key}: false positives gone since the baseline: " + ", ".join(gone[:20]))
    return passed, lines + ([""] + details if details else [])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("results", type=Path)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("--write", action="store_true", help="record the results as the baseline")
    parser.add_argument("--note", default="")
    parser.add_argument("--known-from", type=Path, action="append", default=[],
                        help="with --write: earlier rounds whose false positives the baseline accepts")
    args = parser.parse_args(argv)
    rows = read_rows(args.results)
    if args.write:
        known = [row for path in args.known_from for row in _benchmark_rows(path)]
        with args.baseline.open("w", encoding="utf-8", newline="\n") as out:
            out.write(json.dumps(build_baseline(rows, args.note, known), indent=2, sort_keys=True) + "\n")
        return 0
    passed, lines = check(rows, json.loads(args.baseline.read_text(encoding="utf-8")))
    print("\n".join(lines))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
