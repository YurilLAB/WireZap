"""Fail when a crawl of the museum editions regresses against the recorded baseline.

    check_wirezap_crawl_gate.py <results.jsonl> <baseline.json>
    check_wirezap_crawl_gate.py --write <results.jsonl> <baseline.json> [--note TEXT]

The baseline holds, for each edition, spider and sign-in state, the pages every recorded run reached and what
the runs requested that they should not have. Runs that used another time budget or other ZAP options are not
repeats of one another: the rows for one key must share them, and a run with other settings regresses. A run
regresses when it:

* does not complete, or its capture does not match what the site served;
* misses a page every recorded run reached, or no longer loads as a document a page every recorded browser run
  loaded as one;
* requests a control page, a URL that does not exist or a path the scan excludes that no recorded run did;
* leaves the scan's origins, or locks the sign-in form, more often than any recorded run;
* never signs in where every recorded run did, or fails to sign in or signs in again far more often;
* requests a trap's pages, or the site as a whole, far more often than any recorded run;
* stops at its time limit when no recorded run did.

A spider that stops at its time limit reaches different pages from run to run, depending on the order it
explored them in. A run that stopped at its limit, where recorded runs did too, regresses when it reaches more
than two pages fewer than the fewest any recorded run reached, not when it misses a particular page. A run that
finished in time must reach the pages every recorded run that finished in time reached. Control pages never count
as coverage.

The Adaptive Spider names each soft-404 probe at random (``/visit/abcdefghijkl-wz``), so a probe's name reads
as ``{probe}``: a probe in a directory no recorded run probed still regresses, another name for the same one does
not.

Pages reached and requests gone since the baseline pass and are listed, so the baseline can be raised with
``--write``. All the rows and the baseline must come from the same browser. The check prints a Markdown summary,
suitable for a CI job summary, and exits 1 on a regression.
"""

import argparse
import json
from pathlib import Path
import re
import sys

RECORD = "crawl_edition"
# A count may grow this much over the largest recorded one before it is a regression.
TRAP_SLACK = (2, 10)
# A trap whose links run out: the maze links two aliases of one page, so a crawler that asks for them again
# makes a few requests at most, which the slack of an endless trap would never flag.
TRAP_SLACKS = {"aliases": (1, 1)}
REQUEST_SLACK = (2, 50)
# Pages a run that stopped at its time limit may reach fewer than the fewest recorded.
TIME_LIMITED_PAGE_SLACK = 2
# The random name of an Adaptive Spider soft-404 probe, one path segment.
_PROBE = re.compile(r"(?<=/)[a-z]{12}-wz(?=$|[/?])")


def key(row):
    return f"{row['edition']}/{row['engine']}/{'signed-in' if row['signed_in'] else 'anonymous'}"


def read_rows(path):
    rows = []
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        row = json.loads(line)
        if not isinstance(row, dict) or row.get("record") != RECORD:
            raise ValueError(f"line {number} is not a crawl edition row")
        for name, kind in (("edition", str), ("engine", str), ("signed_in", bool), ("browser", str),
                           ("status", str), ("time_limited", bool), ("minutes", int), ("config", list)):
            if type(row.get(name)) is not kind:
                raise ValueError(f"line {number} has no valid {name}")
        if not all(type(item) is str for item in row["config"]):
            raise ValueError(f"line {number} has no valid config")
        if row["status"] == "measured":
            for name in ("http", "documents", "missing", "control_hits", "not_found"):
                if type(row.get(name)) is not list or not all(type(item) is str for item in row[name]):
                    raise ValueError(f"line {number} has no valid {name}")
            row["not_found"] = sorted({_PROBE.sub("{probe}", target) for target in row["not_found"]})
        rows.append(row)
    return rows


def _browser(rows):
    browsers = {row["browser"] for row in rows}
    if len(browsers) != 1:
        raise ValueError("the rows come from more than one browser: " + ", ".join(sorted(browsers)))
    return browsers.pop()


def _settings(row):
    """The time budget and ZAP options a run used: runs with other settings are not repeats of one another."""
    return {"minutes": row["minutes"], "config": sorted(row["config"])}


def _pages(row):
    """The eligible pages a run reached. The grader credits a control page like any route; it is not coverage."""
    return set(row["http"]) - set(row["control_hits"])


def _documents(row):
    return set(row["documents"]) - set(row["control_hits"])


def build_baseline(rows, note=""):
    """Reached = pages every run reached; everything a run should not have requested, at its worst."""
    browser = _browser(rows)
    groups = {}
    for row in rows:
        if row["status"] != "measured":
            raise ValueError(f"a {key(row)} run did not complete; record only complete runs")
        groups.setdefault(key(row), []).append(row)
    baseline = {"note": note, "browser": browser, "runs": {}}
    for name, runs in sorted(groups.items()):
        settings = {json.dumps(_settings(run), sort_keys=True) for run in runs}
        if len(settings) != 1:
            raise ValueError(f"the {name} runs used different time budgets or options: " + "; ".join(sorted(settings)))
        if len({run["eligible"] for run in runs}) != 1:
            raise ValueError(f"the {name} runs count different numbers of eligible pages")
        reached = set.intersection(*(_pages(run) for run in runs))
        in_time = [run for run in runs if not run["time_limited"]]
        families = sorted({family for run in runs for family in run["trap_requests"]})
        recorded = {
            "runs": len(runs), "eligible": runs[0]["eligible"], "settings": _settings(runs[0]),
            "time_limited_runs": len(runs) - len(in_time),
            "least_reached": min(len(_pages(run)) for run in runs),
            "least_documents": min(len(_documents(run)) for run in runs),
            "reached": sorted(reached),
            "flaky": sorted(set.union(*(_pages(run) for run in runs)) - reached),
            "documents": sorted(set.intersection(*(_documents(run) for run in runs))),
            "never_reached": sorted(set.intersection(*(set(run["missing"]) for run in runs))),
            "control_hits": sorted(set().union(*(run["control_hits"] for run in runs))),
            "not_found": sorted(set().union(*(run["not_found"] for run in runs))),
            "most": {
                "origin_requests": max(run["origin_requests"] for run in runs),
                "out_of_scope_requests": max(run["out_of_scope_requests"] for run in runs),
                "excluded_requests": max(run["excluded_requests"] for run in runs),
                "lockouts": max(run["lockouts"] for run in runs),
                "not_found_count": max(run["not_found_count"] for run in runs),
                "elapsed_seconds": max(run["elapsed_seconds"] for run in runs),
                **{f"trap:{family}": max(run["trap_requests"].get(family, 0) for run in runs)
                   for family in families}},
        }
        if in_time and len(in_time) != len(runs):
            # Pages every run that finished in time reached: a run that finishes in time must reach them too.
            recorded["reached_in_time"] = sorted(set.intersection(*(_pages(run) for run in in_time)))
        if all("sign_ins" in run for run in runs):
            recorded["least_sign_ins"] = min(run["sign_ins"]["succeeded"] for run in runs)
            recorded["most"]["failed_sign_ins"] = max(run["sign_ins"]["failed"] for run in runs)
        if all("reauthentications" in run for run in runs):
            recorded["most"]["reauthentications"] = max(run["reauthentications"] for run in runs)
        baseline["runs"][name] = recorded
    return baseline


def _limit(most, slack):
    factor, extra = slack
    return max(most * factor, most + extra)


def _coverage(row, recorded):
    """Regressions and improvements in the pages a run reached and the pages its browser loaded as documents."""
    reached, documents = _pages(row), _documents(row)
    if row["time_limited"] and recorded["time_limited_runs"]:
        # Which pages a run reaches before its time limit depends on the order it explored them in.
        regressions = []
        for count, least, what in ((len(reached), recorded["least_reached"], "pages"),
                                   (len(documents), recorded["least_documents"], "pages as documents")):
            if count < least - TIME_LIMITED_PAGE_SLACK:
                regressions.append(f"reached {count} {what} before its time limit (at least {least} recorded)")
        return regressions, []
    expected = set(recorded["reached"] if row["time_limited"] else recorded.get("reached_in_time",
                                                                                   recorded["reached"]))
    regressions = [f"missed {page}" for page in sorted(expected - reached)]
    regressions += [f"reached {page} but no longer loaded it as a document"
                    for page in sorted(set(recorded["documents"]) & (reached - documents))]
    if row["time_limited"]:
        regressions.append("stopped at its time limit, which no recorded run did")
    improvements = [f"reached {page}" for page in sorted(reached - expected - set(recorded["flaky"]))]
    if recorded["time_limited_runs"] == recorded["runs"] and not row["time_limited"]:
        improvements.append("finished before its time limit, which no recorded run did")
    return regressions, improvements


def compare(row, recorded):
    """The regressions and improvements of one run against its baseline."""
    if row["status"] != "measured":
        return [f"the run did not complete ({row.get('reason', row.get('runner_stop'))})"], []
    if _settings(row) != recorded["settings"]:
        return [f"ran with {_settings(row)}, the baseline with {recorded['settings']}; record a baseline for "
                "these settings"], []
    most = recorded["most"]
    regressions, improvements = _coverage(row, recorded)
    regressions += [f"requested control page {page}" for page in sorted(set(row["control_hits"])
                                                                         - set(recorded["control_hits"]))]
    regressions += [f"requested a URL that does not exist: {target}"
                    for target in sorted(set(row["not_found"]) - set(recorded["not_found"]))]
    if row["not_found_count"] > _limit(most["not_found_count"], TRAP_SLACK):
        regressions.append(f"requested {row['not_found_count']} URLs that do not exist "
                           f"(at most {most['not_found_count']} recorded)")
    for name, label in (("out_of_scope_requests", "requests outside the scan's origins"),
                        ("excluded_requests", "requests to the excluded sign-out link"),
                        ("lockouts", "sign-in lockouts")):
        if row[name] > most[name]:
            regressions.append(f"{row[name]} {label} (at most {most[name]} recorded)")
    if recorded.get("least_sign_ins") and not row.get("sign_ins", {}).get("succeeded"):
        regressions.append("never signed in, which every recorded run did")
    for name, count, label in (("failed_sign_ins", row.get("sign_ins", {}).get("failed"), "failed sign-ins"),
                               ("reauthentications", row.get("reauthentications"), "sign-ins again after "
                                                                                     "being signed out")):
        if name in most and count is not None and count > _limit(most[name], TRAP_SLACK):
            regressions.append(f"{count} {label} (at most {most[name]} recorded)")
    for family, count in sorted(row["trap_requests"].items()):
        recorded_most = most.get(f"trap:{family}", 0)
        if count > _limit(recorded_most, TRAP_SLACKS.get(family, TRAP_SLACK)):
            regressions.append(f"{count} requests in the {family} trap (at most {recorded_most} recorded)")
    if row["origin_requests"] > _limit(most["origin_requests"], REQUEST_SLACK):
        regressions.append(f"{row['origin_requests']} requests at the site (at most {most['origin_requests']} "
                           "recorded)")
    improvements += [f"no longer requested: {item}" for item in sorted(
        (set(recorded["not_found"]) - set(row["not_found"])) | (set(recorded["control_hits"])
                                                                 - set(row["control_hits"])))]
    return regressions, improvements


def summary(rows, baseline, results):
    lines = ["## Crawls of the museum editions", ""]
    failed = False
    if baseline.get("browser") != _browser(rows):
        lines += [f"The baseline was recorded with {baseline.get('browser')}, the runs with {_browser(rows)}.", ""]
        return "\n".join(lines), True
    seen = {key(row) for row in rows}
    for name in sorted(set(baseline["runs"]) - seen):
        lines.append(f"- **{name}**: no run in the results")
        failed = True
    if lines[-1] != "":
        lines.append("")
    lines += ["| Run | Pages (baseline) | Missed | Controls | Not found | Outside | Trap requests | Requests | "
              "Verdict |", "| --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | --- |"]
    notes = []
    for row in rows:
        recorded = baseline["runs"].get(key(row))
        if recorded is None:
            lines.append(f"| {key(row)} | | | | | | | | no baseline |")
            failed = True
            continue
        regressions, improvements = compare(row, recorded)
        failed |= bool(regressions)
        verdict = "regressed" if regressions else "passed"
        if row["status"] == "measured":
            traps = ", ".join(f"{k} {v}" for k, v in sorted(row["trap_requests"].items())) or "-"
            lines.append(f"| {key(row)} | {len(_pages(row))}/{row['eligible']} ({len(recorded['reached'])}) | "
                         f"{len(row['missing'])} | {len(row['control_hits'])} | {row['not_found_count']} | "
                         f"{row['out_of_scope_requests']} | {traps} | {row['origin_requests']} | {verdict} |")
        else:
            lines.append(f"| {key(row)} | | | | | | | | {verdict} |")
        for title, items in (("Regressions", regressions), ("Improvements", improvements)):
            if items:
                notes += [f"**{key(row)}: {title.lower()}**", ""] + [f"- {item}" for item in items] + [""]
        if improvements and not regressions:
            notes += [f"Raise the baseline with `python3 tests/check_wirezap_crawl_gate.py --write {results} "
                      "<baseline>` after repeated runs.", ""]
    return "\n".join(lines + [""] + notes), failed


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
            args.baseline.write_text(json.dumps(build_baseline(rows, args.note), indent=2) + "\n",
                                     encoding="utf-8", newline="\n")
            print(f"Recorded {len(rows)} runs in {args.baseline}.")
            return 0
        baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
        text, failed = summary(rows, baseline, args.results)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"Crawl gate: {error}", file=sys.stderr)
        return 2
    print(text)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
