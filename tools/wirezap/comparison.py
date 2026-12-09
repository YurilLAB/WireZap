"""Compare two recorded WireZap assessments for an offline team review."""

from .assessment import report_from_record
from .coverage import observed_spider_provider
from .report import validate_selector


_CONTEXT_LIMITS = {
    "environment_id": "environment_changed",
    "role_id": "role_changed",
    "policy_id": "policy_changed",
}


def _declared_context(record):
    if "comparison_context" not in record:
        return None
    context = record["comparison_context"]
    if not isinstance(context, dict) or context.keys() != _CONTEXT_LIMITS.keys():
        raise ValueError("Invalid comparison context fields")
    for key in _CONTEXT_LIMITS:
        validate_selector(context[key], key)
    return context


def _context_limits(before, after, required):
    earlier, later = _declared_context(before), _declared_context(after)
    if earlier is None and later is None and not required:
        return []
    if earlier is None or later is None:
        return ["comparison_context_missing"]
    return [limit for key, limit in _CONTEXT_LIMITS.items() if earlier[key] != later[key]]


def _har_rules(record):
    return {
        rule["route_id"]: (
            rule["method"], rule["url"], rule["body_sha256"].lower(), rule.get("expected_status"),
            rule.get("require_document_request", False),
        )
        for rule in record["har"]["routes"]
    }


def _comparison_limits(before, after, before_report, after_report, finding_set_changed):
    reports = (("before", before_report), ("after", after_report))
    limits = [
        f"{side}_coverage_incomplete" for side, report in reports
        if report["coverage"]["status"] == "incomplete"
    ]
    limits.extend(
        f"{side}_coverage_from_copies" for side, report in reports
        if "reached_from_copies" in report["coverage"]
    )
    limits.extend(
        f"{side}_findings_inconclusive" for side, report in reports
        if any(row["verification"] == "inconclusive" for row in report["findings"])
    )

    before_coverage, after_coverage = before["coverage"], after["coverage"]
    if before["schema_version"] == 4 or after["schema_version"] == 4:
        earlier, later = (observed_spider_provider(r["coverage"]) if r["schema_version"] == 4
                          else None for r in (before, after))
        if earlier is None or later is None:
            limits.append("spider_provider_unknown")
        elif earlier != later:
            limits.append("spider_provider_changed")
    if set(before_coverage.get("expected_routes", [])) != set(after_coverage.get("expected_routes", [])):
        limits.append("route_inventory_changed")
    before_auth = before_coverage.get("authentication_required")
    after_auth = after_coverage.get("authentication_required")
    if before_auth is None or after_auth is None:
        limits.append("authentication_requirement_unknown")
    elif before_auth != after_auth:
        limits.append("authentication_requirement_changed")

    if ("har" in before) != ("har" in after):
        limits.append("evidence_source_changed")
    elif "har" in before:
        before_rules, after_rules = _har_rules(before), _har_rules(after)
        if any(before_rules[route] != after_rules[route] for route in before_rules.keys() & after_rules.keys()):
            limits.append("har_route_rules_changed")
        if before["har"]["sha256"].lower() == after["har"]["sha256"].lower():
            limits.append("har_capture_reused")
    if finding_set_changed:
        limits.append("finding_set_changed")
    return limits


def _finding_state(finding):
    if finding is None:
        return None
    return {"severity": finding["severity"], "verification": finding["verification"]}


def compare_assessments(before, after, *, before_har=None, after_har=None, require_context=False):
    """Return a shareable comparison of two validated records from one project.

    An absent finding stays absent. Declared coverage and finding verdicts carry
    over from each report. Scope and coverage signals describe the records, and
    optional context labels describe declared conditions. Their provenance and
    the real conditions of each run still require independent evidence.
    """
    before_report = report_from_record(before, har=before_har)
    after_report = report_from_record(after, har=after_har)
    if before["project_id"] != after["project_id"]:
        raise ValueError("Assessments refer to different projects")
    if before["run_id"] == after["run_id"]:
        raise ValueError("Assessments refer to the same run")

    earlier = {finding["finding_id"]: finding for finding in before_report["findings"]}
    later = {finding["finding_id"]: finding for finding in after_report["findings"]}
    findings = []
    for finding_id in sorted(earlier.keys() | later.keys()):
        before_finding = earlier.get(finding_id)
        after_finding = later.get(finding_id)
        findings.append({
            "finding_id": finding_id,
            "rule_id": (before_finding or after_finding)["rule_id"],
            "before": _finding_state(before_finding),
            "after": _finding_state(after_finding),
        })

    limits = _comparison_limits(
        before, after, before_report, after_report, earlier.keys() != later.keys()
    )
    limits.extend(_context_limits(before, after, require_context))
    return {
        "schema_version": 1,
        "before": {key: before_report[key] for key in ("assessment_id", "coverage")},
        "after": {key: after_report[key] for key in ("assessment_id", "coverage")},
        "comparison_limits": limits,
        "findings": findings,
    }
