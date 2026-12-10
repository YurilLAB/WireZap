"""Fail when a scan of the clinic editions regresses against the recorded baseline.

    check_wirezap_clinic_gate.py <results.jsonl> <baseline.json>
    check_wirezap_clinic_gate.py --write <results.jsonl> <baseline.json> [--note TEXT]

The baseline holds, for each clinic edition (``fixture_wirezap_clinic_editions``), the seeded issues every
recorded scan detected and the false positives any recorded scan reported. A scan regresses when it:

* does not complete;
* misses an issue every recorded scan detected;
* reports a false positive no recorded scan reported, which in the patched and lookalikes editions is any
  alert of a scored rule the baseline does not list;
* stops signing in to the portal, or requests its sign-out link, which the scan excludes, when no recorded
  scan did, or more than twice as often as any recorded scan did (PTK's browser follows the link a varying
  number of times);
* scans an edition that seeds a different number of issues than the baseline knew: record a new one.

Issues detected, false positives gone and fewer requests to the sign-out link since the baseline pass and
are listed, so the baseline can be raised with ``--write``. All the rows and the baseline must come from the same browser. The check prints a
Markdown summary, suitable for a CI job summary, and exits 1 on a regression.
"""

import argparse
import json
from pathlib import Path
import sys

RECORD = "detection_clinic"
CATEGORIES = ("passive", "active", "browser")


def _check(row, where):
    """Refuse a row whose fields the gate reads are missing or of the wrong type."""
    if not isinstance(row, dict) or row.get("record") != RECORD:
        raise ValueError(f"{where} is not a clinic edition row")
    for name in ("edition", "browser", "status"):
        if not isinstance(row.get(name), str):
            raise ValueError(f"{where} has no valid {name}")
    if row["status"] != "measured":
        return
    for name in ("detected", "false_positives"):
        if not isinstance(row.get(name), list) or not all(isinstance(item, str) for item in row[name]):
            raise ValueError(f"{where} has no valid {name}")
    for name in ("seeded", "negatives", "signed_in_requests", "sign_out_requests"):
        if type(row.get(name)) is not int:
            raise ValueError(f"{where} has no valid {name}")
    if not isinstance(row.get("categories"), dict) or set(row["categories"]) != set(CATEGORIES):
        raise ValueError(f"{where} has no valid categories")


def read_rows(path):
    rows = []
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        row = json.loads(line)
        _check(row, f"line {number}")
        rows.append(row)
    return rows


def _browser(rows):
    browsers = {row["browser"] for row in rows}
    if len(browsers) != 1:
        raise ValueError("the rows come from more than one browser: " + ", ".join(sorted(browsers)))
    return browsers.pop()


def _worst(values):
    present = [value for value in values if value is not None]
    return min(present) if present else None


def build_baseline(rows, note=""):
    """Detected = issues every scan found; false positives = any scan's; the worst of the other counts."""
    browser = _browser(rows)
    editions = {}
    for number, row in enumerate(rows, 1):
        _check(row, f"row {number}")
        if row["status"] != "measured":
            raise ValueError(f"a {row['edition']} scan did not complete; record only complete scans")
        editions.setdefault(row["edition"], []).append(row)
    baseline = {"note": note, "browser": browser, "editions": {}}
    for edition, runs in sorted(editions.items()):
        detected = set.intersection(*(set(run["detected"]) for run in runs))
        categories = {category: {
            "seeded": runs[0]["categories"][category]["seeded"],
            "precision": _worst(run["categories"][category]["precision"] for run in runs),
            "recall": _worst(run["categories"][category]["recall"] for run in runs)} for category in CATEGORIES}
        baseline["editions"][edition] = {
            "runs": len(runs), "seeded": runs[0]["seeded"], "negatives": runs[0]["negatives"],
            "categories": categories, "detected": sorted(detected),
            "flaky_detections": sorted(set.union(*(set(run["detected"]) for run in runs)) - detected),
            "false_positives": sorted(set().union(*(run["false_positives"] for run in runs))),
            "least_signed_in_requests": min(run["signed_in_requests"] for run in runs),
            "most_sign_out_requests": max(run["sign_out_requests"] for run in runs)}
    return baseline


def compare(row, recorded):
    """The regressions and improvements of one scan against its edition's baseline."""
    if row["status"] != "measured":
        return [f"the scan did not complete ({row.get('reason', row.get('runner_stop'))})"], []
    if row["seeded"] != recorded["seeded"]:
        return [f"the edition seeds {row['seeded']} issues and the baseline {recorded['seeded']}: "
                "record a new baseline"], []
    detected, expected = set(row["detected"]), set(recorded["detected"])
    false, known = set(row["false_positives"]), set(recorded["false_positives"])
    regressions = [f"missed {case}" for case in sorted(expected - detected)]
    regressions += [f"new false positive {label}" for label in sorted(false - known)]
    if recorded["least_signed_in_requests"] > 0 and row["signed_in_requests"] == 0:
        regressions.append("never signed in to the portal")
    most = recorded["most_sign_out_requests"]
    if row["sign_out_requests"] > 2 * most:
        regressions.append(f"requested the excluded sign-out link {row['sign_out_requests']} times "
                           f"(at most {most} recorded)")
    improvements = [f"detected {case}" for case in sorted(detected - expected - set(recorded["flaky_detections"]))]
    improvements += [f"no longer reported: {label}" for label in sorted(known - false)]
    if row["sign_out_requests"] < most:
        improvements.append(f"requested the excluded sign-out link {row['sign_out_requests']} times "
                            f"(up to {most} recorded)")
    return regressions, improvements


def _rate(value):
    return "n/a" if value is None else f"{value:.3f}"


def summary(rows, baseline, results):
    lines = ["## Scans of the clinic editions", ""]
    if baseline.get("browser") != _browser(rows):
        lines.append(f"The baseline was recorded with {baseline.get('browser')}, the scans with {_browser(rows)}.")
        return "\n".join(lines), True
    failed = False
    for edition in sorted(set(baseline["editions"]) - {row["edition"] for row in rows}):
        lines.append(f"- **{edition}**: no scan in the results")
        failed = True
    for index, row in enumerate(rows, 1):
        recorded = baseline["editions"].get(row["edition"])
        if recorded is None:
            lines += [f"### Scan {index}: {row['edition']}", "", "No baseline for this edition.", ""]
            failed = True
            continue
        regressions, improvements = compare(row, recorded)
        failed |= bool(regressions)
        lines += [f"### Scan {index}: {row['edition']} edition, {'regressed' if regressions else 'passed'}", ""]
        if row["status"] == "measured":
            lines += ["| Category | Seeded | Found | False positives | Missed | Precision (baseline) | "
                      "Recall (baseline) |", "| --- | ---: | ---: | ---: | ---: | --- | --- |"]
            for category in CATEGORIES:
                now, then = row["categories"][category], recorded["categories"][category]
                lines.append(f"| {category} | {now['seeded']} | {now['true_positives']} | {now['false_positives']} "
                             f"| {now['missed']} | {_rate(now['precision'])} ({_rate(then['precision'])}) | "
                             f"{_rate(now['recall'])} ({_rate(then['recall'])}) |")
            lines += ["", f"{row['negatives']} pages without a seeded issue, {row['elapsed_seconds']} seconds, "
                          f"{row['origin_requests']} requests at the site, {row['signed_in_requests']} of them "
                          "signed in.", ""]
        for title, items in (("Regressions", regressions), ("Improvements", improvements)):
            if items:
                lines += [f"**{title}**", ""] + [f"- {item}" for item in items] + [""]
        if improvements and not regressions:
            lines += [f"Raise the baseline with `python3 tests/check_wirezap_clinic_gate.py --write {results} "
                      "<baseline>` after repeated scans.", ""]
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
            raise ValueError("the results hold no scans")
        if args.write:
            args.baseline.write_text(json.dumps(build_baseline(rows, args.note), indent=2) + "\n",
                                     encoding="utf-8", newline="\n")
            print(f"Recorded {len(rows)} scans in {args.baseline}.")
            return 0
        baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
        text, failed = summary(rows, baseline, args.results)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"Clinic gate: {error}", file=sys.stderr)
        return 2
    print(text)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
