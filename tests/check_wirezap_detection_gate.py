"""Fail when detection on the seeded corpus regresses against the recorded baseline.

    check_wirezap_detection_gate.py <results.jsonl> <baseline.json>
    check_wirezap_detection_gate.py --write <results.jsonl> <baseline.json> [--note TEXT]

The baseline lists, for each corpus edition, the seeded cases that every recorded run detected and the false
positives that any recorded run reported. A run regresses when it misses a case the baseline detects, reports a
false positive the baseline does not list, or does not complete. Improvements, cases detected or false positives
gone since the baseline, pass and are listed so the baseline can be raised with ``--write``.

The check prints a Markdown summary, suitable for a CI job summary, and exits 1 on a regression.
"""

import argparse
import json
from pathlib import Path
import sys

CATEGORIES = ("passive", "active", "browser")


def read_rows(path):
    rows = []
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        row = json.loads(line)
        if not isinstance(row, dict) or row.get("record") != "detection_corpus":
            raise ValueError(f"line {number} is not a detection corpus row")
        rows.append(row)
    return rows


def build_baseline(rows, note=""):
    """Detected = cases every run found; false positives = any run's; category minimums for reference."""
    editions = {}
    for row in rows:
        if row.get("status") != "measured":
            raise ValueError(f"a {row.get('edition')} run did not complete; record only complete runs")
        editions.setdefault(row["edition"], []).append(row)
    baseline = {"note": note, "editions": {}}
    for edition, runs in sorted(editions.items()):
        detected = set.intersection(*(set(run["detected"]) for run in runs))
        flaky = set.union(*(set(run["detected"]) for run in runs)) - detected
        categories = {}
        for category in CATEGORIES:
            values = [run["categories"][category] for run in runs if category in run["categories"]]
            if values:
                categories[category] = {
                    "seeded": values[0]["seeded"],
                    "precision": min((v["precision"] for v in values if v["precision"] is not None), default=None),
                    "recall": min(v["recall"] for v in values)}
        baseline["editions"][edition] = {
            "runs": len(runs), "seeded": sum(c["seeded"] for c in categories.values()),
            "negatives": runs[0]["negatives"], "categories": categories,
            "detected": sorted(detected), "flaky_detections": sorted(flaky),
            "false_positives": sorted(set().union(*(run["false_positives"] for run in runs)))}
    return baseline


def compare(row, recorded):
    """The regressions and improvements of one run against an edition's baseline."""
    if row.get("status") != "measured":
        return [f"the run did not complete ({row.get('reason', row.get('runner_stop'))})"], []
    detected, expected = set(row["detected"]), set(recorded["detected"])
    false, known = set(row["false_positives"]), set(recorded["false_positives"])
    regressions = [f"missed {case}" for case in sorted(expected - detected)]
    regressions += [f"new false positive {label}" for label in sorted(false - known)]
    improvements = [f"detected {case}" for case in sorted(detected - expected - set(recorded["flaky_detections"]))]
    improvements += [f"no longer reported: {label}" for label in sorted(known - false)]
    return regressions, improvements


def _rate(value):
    return "n/a" if value is None else f"{value:.3f}"


def summary(rows, baseline, results):
    lines = ["## Detection on the seeded corpus", ""]
    failed = False
    seen = {row.get("edition") for row in rows}
    for edition in sorted(set(baseline["editions"]) - seen):
        lines.append(f"- **{edition}**: no run in the results")
        failed = True
    for index, row in enumerate(rows, 1):
        edition = row.get("edition")
        recorded = baseline["editions"].get(edition)
        if recorded is None:
            lines += [f"### Run {index}: {edition}", "", "No baseline for this edition.", ""]
            failed = True
            continue
        regressions, improvements = compare(row, recorded)
        failed |= bool(regressions)
        verdict = "regressed" if regressions else "passed"
        lines += [f"### Run {index}: {edition} edition, {verdict}", ""]
        if row.get("status") == "measured":
            lines += ["| Category | Seeded | Found | False positives | Missed | Precision (baseline) | "
                      "Recall (baseline) |", "| --- | ---: | ---: | ---: | ---: | --- | --- |"]
            for category in CATEGORIES:
                now, then = row["categories"].get(category), recorded["categories"].get(category)
                if now is None:
                    continue
                then = then or {"precision": None, "recall": None}
                lines.append(f"| {category} | {now['seeded']} | {now['true_positives']} | {now['false_positives']} "
                             f"| {now['missed']} | {_rate(now['precision'])} ({_rate(then['precision'])}) | "
                             f"{_rate(now['recall'])} ({_rate(then['recall'])}) |")
            lines += ["", f"{row['negatives']} negative controls, {row['elapsed_seconds']} seconds, "
                          f"{row['origin_requests']} requests at the site.", ""]
        for title, items in (("Regressions", regressions), ("Improvements", improvements)):
            if items:
                lines += [f"**{title}**", ""] + [f"- {item}" for item in items] + [""]
        if improvements and not regressions:
            lines += [f"Raise the baseline with `python3 tests/check_wirezap_detection_gate.py --write {results} "
                      "tests/fixtures/detection-baseline.json` after repeated runs.", ""]
    return "\n".join(lines), failed


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--write", action="store_true", help="record the results as the new baseline")
    parser.add_argument("--note", default="", help="with --write: what the baseline was recorded on")
    parser.add_argument("results", type=Path)
    parser.add_argument("baseline", type=Path)
    args = parser.parse_args(argv)
    try:
        rows = read_rows(args.results)
        if not rows:
            raise ValueError("the results hold no runs")
        if args.write:
            args.baseline.write_text(json.dumps(build_baseline(rows, args.note), indent=2) + "\n", encoding="utf-8",
                                     newline="\n")
            print(f"Recorded {len(rows)} runs in {args.baseline}.")
            return 0
        baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
    except (OSError, ValueError, KeyError) as error:
        print(f"Detection gate: {error}", file=sys.stderr)
        return 2
    text, failed = summary(rows, baseline, args.results)
    print(text)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
