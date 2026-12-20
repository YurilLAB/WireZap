"""Fail when detection or crawl coverage on the application benchmark regresses against the recorded baseline.

    check_wirezap_appbench_gate.py <results.jsonl> <baseline.json>
    check_wirezap_appbench_gate.py --write <results.jsonl> <baseline.json> [--note TEXT] [--unstable CLASS[:VARIANT]]

The baseline holds, for detection, the bugs every recorded run detected and the false positives any recorded
run reported; for each crawl engine, the case entries every recorded run reached. A run regresses when it
misses a bug or an entry the baseline has, reports a false positive the baseline does not list, does not
complete, or was made on another site (seed or size) than the baseline. Improvements pass and are listed, so
the baseline can be raised with ``--write`` after repeated runs.

``--unstable`` names bugs whose detection is known to come and go at random, such as those found only through
an out-of-band callback the OAST add-on can lose under a concurrent scan. They are not compared one by one;
instead a run regresses when it detects fewer of them than half the fewest any recorded run detected, so a
callback service that stops working still fails the check.

The check prints a Markdown summary, suitable for a CI job summary, and exits 1 on a regression.
"""

import argparse
import json
import math
from pathlib import Path
import sys

RECORD = "appbench"


def read_rows(path):
    rows = []
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except ValueError:
            # The loopback wrapper prints a line of its own first.
            continue
        if not isinstance(row, dict) or row.get("record") != RECORD:
            raise ValueError(f"line {number} is not an application benchmark row")
        rows.append(row)
    return rows


def _key(row):
    return "detect" if row["mode"] == "detect" else f"crawl {row['engine']}{'' if row['signed_in'] else ' anonymous'}"


def _reached(row):
    coverage = row["coverage"]
    entries = coverage["entries"]
    return entries, set(coverage["missed"])


def unstable_cases(selectors, seed, copies):
    """The bug IDs that ``CLASS`` or ``CLASS:VARIANT`` selectors name on the site of ``seed`` and ``copies``."""
    from fixture_wirezap_appbench import catalog

    bugs = [case for case in catalog(seed, copies).cases if case.vulnerable]
    chosen = set()
    for selector in selectors:
        cls, _, variant = selector.partition(":")
        found = {case.id for case in bugs if case.cls == cls and variant in ("", case.variant)}
        if not found:
            raise ValueError(f"--unstable {selector} names no bug")
        chosen |= found
    return sorted(chosen)


def build_baseline(rows, note="", unstable=()):
    runs = {}
    for row in rows:
        if row.get("status") != "measured":
            raise ValueError(f"a {_key(row)} run did not complete; record only complete runs")
        runs.setdefault(_key(row), []).append(row)
    versions = {row.get("version") for row in rows}
    if len(versions) != 1:
        raise ValueError(f"the runs were made with different products: {sorted(versions, key=str)}; "
                         "record one product's runs only")
    sites = {(row["seed"], row["copies"]) for row in rows}
    if len(sites) != 1:
        raise ValueError(f"the runs were made on different sites: {sorted(sites, key=str)}")
    (seed, copies), = sites
    baseline = {"note": note, "seed": seed, "copies": copies, "runs": {}}
    for key, group in sorted(runs.items()):
        if key == "detect":
            group_unstable = set(unstable_cases(unstable, seed, copies)) if unstable else set()
            detected = set.intersection(*(set(run["detected"]) for run in group)) - group_unstable
            baseline["runs"][key] = {
                "runs": len(group), "version": group[0].get("version"),
                "detected": sorted(detected),
                "flaky_detections": sorted(set.union(*(set(run["detected"]) for run in group)) - detected
                                           - group_unstable),
                "false_positives": sorted(set().union(*(run["false_positives"] for run in group))),
                "totals": group[0]["totals"], "covered_totals": group[0]["covered_totals"]}
            if group_unstable:
                fewest = min(len(group_unstable & set(run["detected"])) for run in group)
                baseline["runs"][key]["unstable"] = {"selectors": sorted(unstable), "cases": sorted(group_unstable),
                                                     "fewest": fewest, "floor": math.ceil(fewest / 2)}
        else:
            missed = set.union(*(_reached(run)[1] for run in group))
            always = set.intersection(*(_reached(run)[1] for run in group))
            baseline["runs"][key] = {"runs": len(group), "entries": group[0]["coverage"]["entries"],
                                     "missed": sorted(missed), "flaky_misses": sorted(missed - always),
                                     "reached": group[0]["coverage"]["entries"] - len(missed)}
    return baseline


def compare(row, recorded):
    if row.get("status") != "measured":
        return [f"the run did not complete ({row.get('reason', row.get('runner_stop'))})"], []
    if row["mode"] == "detect":
        detected, expected = set(row["detected"]), set(recorded["detected"])
        false, known = set(row["false_positives"]), set(recorded["false_positives"])
        regressions = [f"missed {case}" for case in sorted(expected - detected)]
        unstable = recorded.get("unstable")
        if unstable:
            found = len(detected & set(unstable["cases"]))
            if found < unstable["floor"]:
                regressions.append(f"detected {found} of the unstable bugs ({', '.join(unstable['selectors'])}); "
                                   f"at least {unstable['floor']} expected, the fewest recorded was "
                                   f"{unstable['fewest']}")
        regressions += [f"new false positive {label}" for label in sorted(false - known)]
        improvements = [f"detected {case}" for case in sorted(detected - expected - set(recorded["flaky_detections"])
                                                              - set((unstable or {}).get("cases", ())))]
        improvements += [f"no longer reported: {label}" for label in sorted(known - false)]
        return regressions, improvements
    _, missed = _reached(row)
    known = set(recorded["missed"])
    regressions = [f"no longer reached {case}" for case in sorted(missed - known)]
    improvements = [f"reached {case}" for case in sorted(known - missed - set(recorded["flaky_misses"]))]
    return regressions, improvements


def _rate(value):
    return "n/a" if value is None else f"{value:.3f}"


def summary(rows, baseline, results):
    lines = ["## Application benchmark", ""]
    failed = False
    seen = {_key(row) for row in rows}
    for key in sorted(set(baseline["runs"]) - seen):
        lines.append(f"- **{key}**: no run in the results")
        failed = True
    for index, row in enumerate(rows, 1):
        key = _key(row)
        recorded = baseline["runs"].get(key)
        if recorded is None:
            lines += [f"### Run {index}: {key}", "", "No baseline for this run.", ""]
            failed = True
            continue
        if (row.get("seed"), row.get("copies")) != (baseline["seed"], baseline["copies"]):
            lines += [f"### Run {index}: {key}", "", f"Made on seed {row.get('seed')}, size {row.get('copies')}; "
                      f"the baseline is for seed {baseline['seed']}, size {baseline['copies']}.", ""]
            failed = True
            continue
        regressions, improvements = compare(row, recorded)
        failed |= bool(regressions)
        lines += [f"### Run {index}: {key}, {'regressed' if regressions else 'passed'}", ""]
        if row.get("status") == "measured" and row["mode"] == "detect":
            now, then = row["covered_totals"], recorded["covered_totals"]
            lines += ["| | Bugs | Detected | False positives | Precision (baseline) | Recall (baseline) |",
                      "| --- | ---: | ---: | ---: | --- | --- |",
                      f"| Classes with a rule | {now['seeded']} | {now['detected']} | {now['false_positives']} | "
                      f"{_rate(now['precision'])} ({_rate(then['precision'])}) | {_rate(now['recall'])} "
                      f"({_rate(then['recall'])}) |", "",
                      f"{row['scan_requests']} scan requests in {row['scan_seconds']} seconds.", ""]
        elif row.get("status") == "measured":
            coverage = row["coverage"]
            lines += [f"Reached {coverage['reached']} of {coverage['entries']} entries (baseline "
                      f"{recorded['reached']}) with {row['origin_requests']} requests.", ""]
        for title, items in (("Regressions", regressions), ("Improvements", improvements)):
            if items:
                lines += [f"**{title}**", ""] + [f"- {item}" for item in items] + [""]
        if improvements and not regressions:
            lines += [f"Raise the baseline with `python3 tests/check_wirezap_appbench_gate.py --write {results} "
                      "tests/fixtures/appbench-baseline.json` after repeated runs.", ""]
    return "\n".join(lines), failed


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--write", action="store_true", help="record the results as the new baseline")
    parser.add_argument("--note", default="", help="with --write: what the baseline was recorded on")
    parser.add_argument("--unstable", action="append", default=[], metavar="CLASS[:VARIANT]",
                        help="with --write: bugs whose detection comes and goes at random, gated as a group")
    parser.add_argument("results", type=Path)
    parser.add_argument("baseline", type=Path)
    args = parser.parse_args(argv)
    try:
        rows = read_rows(args.results)
        if not rows:
            raise ValueError("the results hold no runs")
        if args.write:
            baseline = build_baseline(rows, args.note, args.unstable)
            args.baseline.write_text(json.dumps(baseline, indent=2) + "\n", encoding="utf-8", newline="\n")
            print(f"Recorded {len(rows)} runs in {args.baseline}.")
            return 0
        baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
    except (OSError, ValueError, KeyError) as error:
        print(f"Application benchmark gate: {error}", file=sys.stderr)
        return 2
    text, failed = summary(rows, baseline, args.results)
    print(text)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
