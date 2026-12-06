"""Print a GitHub Actions summary of the fixed paired benchmark."""

from pathlib import Path
import sys

from score_wirezap_site_pair import (
    DOCUMENT_ROUTES, ENGINES, FINDING_ROUTES, HTTP_INVENTORY, PROTECTED, VARIANTS,
    acceptance_issues, score_site_pair,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.wirezap.json_input import decode_json, read_bytes


ENGINE_LABELS = {"spider": "Traditional", "spiderClient": "Client", "spiderAjax": "Native AJAX", "team": "Team union"}
SITE_LABELS = {"good": "Clean", "bad": "Flagged"}


def _count(value, maximum):
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError("Invalid count")
    return value


def _coverage(group, inventory):
    values = []
    for key, expected in (("public", inventory - PROTECTED), ("protected", inventory & PROTECTED)):
        size = len(expected)
        if _count(group[key]["expected"], size) != size:
            raise ValueError("Unexpected inventory size")
        values.append(f"{_count(group[key]['reached'], size)}/{size}")
    return values


def _check_passing_scores(result):
    # Rebuild the union from engine observations before displaying a pass. The
    # stored totals and team row may have been copied from a different run.
    runs = {}
    for variant in VARIANTS:
        for engine in ENGINES:
            row = result["variants"][variant]["engines"][engine]
            findings = row["findings"]
            documents = row["documents"]
            runs[variant, engine] = {
                "status": "complete",
                "http": row["http"]["public"]["routes"] + row["http"]["protected"]["routes"],
                "documents": (
                    [] if documents is None else documents["public"]["routes"] + documents["protected"]["routes"]
                ),
                "blocked": row["blocked"],
                "control_arrivals": row["control_arrivals"],
                "findings": [(item["rule"], item["route"])
                             for item in findings["matched"] + findings["unexpected"]],
            }
    scored = score_site_pair(ENGINES, runs)
    if scored["variants"] != result["variants"] or acceptance_issues(scored):
        raise ValueError("Recorded scores disagree with benchmark acceptance")


def summary(result):
    if type(result["schema_version"]) is not int or result["schema_version"] != 1:
        raise ValueError("Unknown score format")
    planned = len(ENGINES) * len(VARIANTS)
    if _count(result["planned_runs"], planned) != planned:
        raise ValueError("Incomplete benchmark plan")
    completed = _count(result["completed_runs"], planned)
    if result["status"] != ("complete" if completed == planned else "incomplete"):
        raise ValueError("Inconsistent benchmark status")
    if not isinstance(result["acceptance_issues"], list):
        raise ValueError("Invalid acceptance result")
    acceptance = "failed" if result["acceptance_issues"] else "passed"
    lines = [
        "### Paired spider benchmark", "",
        f"{completed}/{planned} engine runs produced complete evidence. Benchmark acceptance {acceptance}.", "",
        "| Site | Engine | Evidence | Public HTTP | Protected HTTP | Public documents | Protected documents | TP | FP | FN |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    if not isinstance(result["variants"], dict) or set(result["variants"]) != set(VARIANTS):
        raise ValueError("Unexpected benchmark sites")
    valid_runs = 0
    for variant in VARIANTS:
        site = result["variants"][variant]
        if not isinstance(site["engines"], dict) or set(site["engines"]) != set(ENGINES):
            raise ValueError("Unexpected benchmark engines")
        available = 0
        for engine in (*ENGINES, "team"):
            item = site["team"] if engine == "team" else site["engines"][engine]
            status = item["status"]
            if status not in ("complete", "missing", "incomplete"):
                raise ValueError("Unknown run status")
            if engine == "team" and (status == "complete") != (available == len(ENGINES)):
                raise ValueError("Inconsistent team status")
            cells = [SITE_LABELS[variant], ENGINE_LABELS[engine], status]
            if status != "complete":
                cells.extend(["—"] * 7)
            else:
                available += int(engine != "team")
                cells.extend(_coverage(item["http"], HTTP_INVENTORY))
                if engine == "spider":
                    if item["documents"] is not None:
                        raise ValueError("Unexpected Traditional Spider document counts")
                    cells.extend(["n/a", "n/a"])
                else:
                    cells.extend(_coverage(item["documents"], DOCUMENT_ROUTES))
                truth = len(FINDING_ROUTES) if variant == "bad" else 0
                findings = item["findings"]
                tp, fn = (_count(findings[key], truth) for key in ("tp", "fn"))
                fp = _count(findings["fp"], len(FINDING_ROUTES) * len(HTTP_INVENTORY))
                if tp + fn != truth:
                    raise ValueError("Inconsistent finding totals")
                cells.extend(map(str, (tp, fp, fn)))
            lines.append("| " + " | ".join(cells) + " |")
        valid_runs += available
    if valid_runs != completed:
        raise ValueError("Inconsistent completed-run count")
    if acceptance == "passed":
        if completed != planned:
            raise ValueError("Incomplete runs cannot pass acceptance")
        _check_passing_scores(result)
    lines.extend(["", "Coverage is reached/expected. TP, FP and FN count finding-and-route pairs."])
    return "\n".join(lines)


def main(argv):
    if len(argv) != 1:
        print("Provide one paired benchmark score file.", file=sys.stderr)
        return 2
    try:
        with Path(argv[0]).open("rb") as stream:
            report = summary(decode_json(read_bytes(stream, 1024 * 1024)))
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        print("Could not read a valid paired benchmark score.", file=sys.stderr)
        return 1
    print(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
