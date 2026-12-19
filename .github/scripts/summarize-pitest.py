#!/usr/bin/env python3
"""Summarize a PIT mutations.xml report for a GitHub step summary, and check it against a floor.

Usage: summarize-pitest.py <mutations.xml> <area> [--baseline <json>] [--survivors <n>]

The baseline maps each area to the lowest mutation score (mutants killed, timed out or out of
memory, over all mutants) it may have. A score below its floor fails, so a change that weakens the
tests of an area is seen the night it lands. Prints Markdown; exits 1 when the score is under the
floor.

A mutant whose test process died (RUN_ERROR) is not counted as killed, although PIT counts it:
when every process dies, for a reason that has nothing to do with the mutants, PIT reports them
all killed.
"""

import argparse
import collections
import json
import sys
import xml.etree.ElementTree as ET

DETECTED = {"KILLED", "TIMED_OUT", "MEMORY_ERROR"}


def load(path):
    rows = []
    for mutation in ET.parse(path).getroot().iter("mutation"):
        rows.append({
            "status": mutation.get("status"),
            "detected": mutation.get("status") in DETECTED,
            "class": mutation.findtext("mutatedClass", ""),
            "method": mutation.findtext("mutatedMethod", ""),
            "line": mutation.findtext("lineNumber", ""),
            "mutator": mutation.findtext("mutator", "").rsplit(".", 1)[-1],
            "description": mutation.findtext("description", ""),
            "file": mutation.findtext("sourceFile", ""),
        })
    return rows


def score(rows):
    covered = [r for r in rows if r["status"] != "NO_COVERAGE"]
    killed = sum(1 for r in rows if r["detected"])
    return {
        "mutants": len(rows),
        "killed": killed,
        "survived": sum(1 for r in rows if r["status"] == "SURVIVED"),
        "run_errors": sum(1 for r in rows if r["status"] == "RUN_ERROR"),
        "no_coverage": len(rows) - len(covered),
        "score": round(100.0 * killed / len(rows), 1) if rows else 100.0,
        "strength": round(100.0 * killed / len(covered), 1) if covered else 100.0,
    }


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("mutations")
    parser.add_argument("area")
    parser.add_argument("--baseline")
    parser.add_argument("--survivors", type=int, default=25)
    args = parser.parse_args(argv)

    rows = load(args.mutations)
    total = score(rows)
    floor = None
    if args.baseline:
        with open(args.baseline, encoding="utf-8") as f:
            floor = json.load(f)["areas"].get(args.area)

    out = [f"## Mutation testing: {args.area}", ""]
    out.append(f"{total['killed']} of {total['mutants']} mutants killed: **{total['score']}%** "
               f"(test strength {total['strength']}% of the {total['mutants'] - total['no_coverage']} "
               f"with coverage; {total['survived']} survived, {total['no_coverage']} with no test).")
    if total["run_errors"]:
        out.append(f"**The test process died for {total['run_errors']} of the mutants** (RUN_ERROR). "
                   "They are not counted as killed: run the area with `-Ppit.verbose=true` to see why.")
    if floor is not None:
        verdict = "passes" if total["score"] >= floor else "**is under**"
        out.append(f"The score {verdict} the floor of {floor}% for this area.")
    out += ["", "| Class | Mutants | Killed | Score | Survived | No test |", "|---|---:|---:|---:|---:|---:|"]
    by_class = collections.defaultdict(list)
    for row in rows:
        by_class[row["class"]].append(row)
    for name in sorted(by_class, key=lambda n: score(by_class[n])["score"]):
        s = score(by_class[name])
        out.append(f"| `{name.rsplit('.', 1)[-1]}` | {s['mutants']} | {s['killed']} | {s['score']}% | "
                   f"{s['survived']} | {s['no_coverage']} |")
    survivors = [r for r in rows if r["status"] == "SURVIVED"]
    if survivors:
        out += ["", f"### Surviving mutants (first {min(args.survivors, len(survivors))} of {len(survivors)})",
                "", "A surviving mutant is a change to the code no test noticed.", "",
                "| Where | Change |", "|---|---|"]
        for r in sorted(survivors, key=lambda r: (r["file"], int(r["line"] or 0)))[:args.survivors]:
            out.append(f"| `{r['file']}:{r['line']}` `{r['method']}` | {r['description']} |")
    print("\n".join(out))
    if floor is not None and total["score"] < floor:
        print(f"\nMutation score {total['score']}% of {args.area} is under its floor of {floor}%.",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
