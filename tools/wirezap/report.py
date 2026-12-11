"""Build a shareable report from one assessment's offline results."""

import hashlib
import json
import re


_SELECTOR = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}")
HTTP_METHOD = re.compile(r"[!#$%&'*+.^_`|~0-9A-Z-]{1,32}")
_MAX_NUMBER = 2**31 - 1
_MAX_FINDINGS = 10_000
_COVERAGE_STATES = frozenset({"complete", "incomplete"})
_VERIFICATION_STATES = frozenset(
    {"reproduced", "did_not_reproduce", "inconclusive"}
)
_SEVERITIES = frozenset({"info", "low", "medium", "high"})


def validate_selector(value, field, *, optional=False):
    if type(value) is str and ((optional and value == "") or _SELECTOR.fullmatch(value)):
        return value
    raise ValueError(f"{field} must be a valid opaque identifier")


def _number(value, field, *, minimum=0):
    if type(value) is not int or not minimum <= value <= _MAX_NUMBER:
        raise ValueError(f"{field} must be an integer in the supported range")
    return value


def _choice(value, choices, field):
    if type(value) is not str or value not in choices:
        raise ValueError(f"{field} has an unsupported value")
    return value


def _check_reasons(record, field, *, confirmed):
    reasons = record.get("reasons")
    if type(reasons) is not list or (confirmed and reasons):
        raise ValueError(f"{field} reasons contradict the result or are invalid")


def coverage_counts(coverage):
    """Select and validate the coverage fields used in public output.

    ``reached_from_copies`` appears only when some reached routes were verified
    by nothing but a reused or cached copy of a response.
    """
    if type(coverage) is not dict:
        raise ValueError("coverage must be an object")
    status = _choice(coverage.get("status"), _COVERAGE_STATES, "coverage status")
    expected = _number(coverage.get("expected"), "expected route count")
    reached = _number(coverage.get("reached"), "reached route count")
    if reached > expected or (
        status == "complete" and (expected == 0 or reached != expected)
    ):
        raise ValueError("coverage status contradicts its route counts")
    counts = {"status": status, "expected": expected, "reached": reached}
    if "reached_from_copies" in coverage:
        copies = _number(coverage["reached_from_copies"], "reached from copies count", minimum=1)
        if copies > reached:
            raise ValueError("coverage counts more copied routes than reached routes")
        counts["reached_from_copies"] = copies
    return counts


def validate_rule_id(value):
    # ZAP's rule IDs start at 0 (Directory Browsing).
    return _number(value, "rule_id", minimum=0)


def validate_severity(value):
    return _choice(value, _SEVERITIES, "severity")


def validate_verdict(value):
    return _choice(value, _VERIFICATION_STATES, "verification result")


def _reference(prefix, identity):
    encoded = json.dumps(identity, separators=(",", ":")).encode("ascii")
    return f"{prefix}-{hashlib.sha256(encoded).hexdigest()}"


def _finding_reference(project_id, finding, rule_id):
    method = finding.get("method")
    if type(method) is not str or not HTTP_METHOD.fullmatch(method):
        raise ValueError("method must be a valid uppercase HTTP token")
    identity = [
        "wirezap-finding-v1",
        project_id,
        validate_selector(finding.get("target_id"), "target_id"),
        rule_id,
        validate_selector(finding.get("variant", ""), "variant", optional=True),
        method,
        validate_selector(finding.get("route_id"), "route_id"),
        validate_selector(finding.get("input_id", ""), "input_id", optional=True),
    ]
    return _reference("wz1", identity)


def _finding_summary(project_id, run_id, finding):
    if type(finding) is not dict:
        raise ValueError("each finding must be an object")
    if validate_selector(finding.get("project_id"), "finding project_id") != project_id:
        raise ValueError("finding does not belong to the requested project")
    if validate_selector(finding.get("run_id"), "finding run_id") != run_id:
        raise ValueError("finding does not belong to the requested run")

    verification = finding.get("verification")
    if type(verification) is not dict:
        raise ValueError("verification must be an object")
    result = validate_verdict(verification.get("result"))
    _check_reasons(verification, "verification", confirmed=result != "inconclusive")
    rule_id = validate_rule_id(finding.get("rule_id"))
    return {
        "finding_id": _finding_reference(project_id, finding, rule_id),
        "rule_id": rule_id,
        "severity": validate_severity(finding.get("severity")),
        "verification": result,
    }


def build_report(project_id: str, run_id: str, coverage: dict, findings: list[dict]) -> dict:
    """Return an allowlisted, JSON-ready report for the requested project and run.

    Selectors are caller-supplied opaque keys rather than URLs or captured text.
    The result contains no supplied selectors, raw reasons or HTTP observations.
    """
    validate_selector(project_id, "project_id")
    validate_selector(run_id, "run_id")
    if type(findings) is not list or len(findings) > _MAX_FINDINGS:
        raise ValueError("findings must be a list of at most 10000 entries")

    summary = coverage_counts(coverage)
    _check_reasons(coverage, "coverage", confirmed=summary["status"] == "complete")
    entries = {}
    for finding in findings:
        entry = _finding_summary(project_id, run_id, finding)
        reference = entry["finding_id"]
        if reference in entries:
            raise ValueError("findings contain a duplicate finding identity")
        entries[reference] = entry

    return {
        "schema_version": 1,
        "assessment_id": _reference("wza1", ["wirezap-assessment-v1", project_id, run_id]),
        "coverage": summary,
        "findings": [entries[key] for key in sorted(entries)],
    }
