"""Optional structured Atheris check for offline finding comparisons."""

import json
import sys

import atheris

with atheris.instrument_imports():
    from tools.wirezap.comparison import compare_assessments


def assessment(source, side):
    identity = {"project_id": "private-project-canary", "run_id": f"private-{side}-canary"}
    browser_ready = source.ConsumeBool()
    extension_ready = source.ConsumeBool()
    authenticated = source.ConsumeBool()
    needs_auth = source.PickValueInList([None, True, False])
    inventory = source.PickValueInList([["private-route-canary"], ["extra", "private-route-canary"]])
    verified_route = source.ConsumeBool()
    exhausted = source.ConsumeBool()
    findings = []
    expected = {}
    for rule in range(1, 5):
        if not source.ConsumeBool():
            continue
        key = {
            **identity, "rule_id": rule, "route_id": "private-route-canary",
            "target_id": "private-target-canary", "method": "GET",
        }
        status = source.PickValueInList([200, 204, 206, 226, 302, 503, True, None])
        observed = source.PickValueInList([True, False, None])
        valid_context = source.ConsumeBool()
        severity = source.PickValueInList(["info", "low", "medium", "high"])
        checks = {
            "context": {**key, "rule_id": rule if valid_context else 999},
            "target_matched": True, "scope_matched": True, "identity_matched": True,
            "rule_matched": True, "rule_executed": True, "processing_complete": True,
            "response_verified": True, "response_status": status, "evidence_observed": observed,
        }
        findings.append({**key, "severity": severity, "evidence_checks": checks})
        verdict = "inconclusive"
        if valid_context and status in (200, 204) and observed is not None:
            verdict = "reproduced" if observed else "did_not_reproduce"
        expected[rule] = {"severity": severity, "verification": verdict}

    record = {
        **identity, "schema_version": 1, "findings": findings,
        "coverage": {
            **identity, "expected_routes": inventory,
            "browser_ready": browser_ready, "extension_ready": extension_ready,
            "authenticated": authenticated,
            "stop_reason": "exhausted" if exhausted else "time_limit",
            "observations": [{
                "route_id": "private-route-canary", "response_status": 200,
                "in_scope": True, "response_verified": verified_route,
            }],
        },
    }
    if needs_auth is not None:
        record["coverage"]["authentication_required"] = needs_auth
    complete = (
        all((browser_ready, extension_ready, exhausted, verified_route))
        and len(inventory) == 1
        and (needs_auth is False or needs_auth is True and authenticated)
    )
    coverage = {
        "expected": len(inventory), "reached": int(verified_route),
        "status": "complete" if complete else "incomplete",
    }
    return record, expected, coverage


def fuzz_comparison(data):
    source = atheris.FuzzedDataProvider(data)
    before, earlier, before_coverage = assessment(source, "before")
    after, later, after_coverage = assessment(source, "after")
    result = compare_assessments(before, after)
    assert result["before"]["assessment_id"] != result["after"]["assessment_id"]
    assert result["before"]["coverage"] == before_coverage
    assert result["after"]["coverage"] == after_coverage
    findings = result["findings"]
    assert len(findings) == len(earlier.keys() | later.keys())
    assert {row["rule_id"]: (row["before"], row["after"]) for row in findings} == {
        rule: (earlier.get(rule), later.get(rule)) for rule in earlier.keys() | later.keys()
    }
    limits = set(result["comparison_limits"])
    assert ("finding_set_changed" in limits) == (earlier.keys() != later.keys())
    assert len(limits) == len(result["comparison_limits"])
    assert ("route_inventory_changed" in limits) == (before_coverage["expected"] != after_coverage["expected"])
    before_auth = before["coverage"].get("authentication_required")
    after_auth = after["coverage"].get("authentication_required")
    auth_unknown = before_auth is None or after_auth is None
    assert ("authentication_requirement_unknown" in limits) == auth_unknown
    assert ("authentication_requirement_changed" in limits) == (not auth_unknown and before_auth != after_auth)
    for side, expected, coverage in (("before", earlier, before_coverage), ("after", later, after_coverage)):
        assert (f"{side}_coverage_incomplete" in limits) == (coverage["status"] == "incomplete")
        assert (f"{side}_findings_inconclusive" in limits) == any(
            row["verification"] == "inconclusive" for row in expected.values()
        )
    assert "private-" not in json.dumps(result)


if __name__ == "__main__":
    atheris.Setup(sys.argv, fuzz_comparison, enable_python_coverage=True)
    atheris.Fuzz()
