"""Optional structured Atheris check for offline finding comparisons."""

import hashlib
import json
import sys

if not __debug__:
    raise SystemExit("Comparison fuzzing requires Python assertions. Run without -O or PYTHONOPTIMIZE.")

import atheris

with atheris.instrument_imports():
    from tools.wirezap.comparison import compare_assessments


def captured_routes(source, inventory):
    """Generate one recorded GET and independently label which route rule can match."""
    origin = "https://private-fixture.invalid/"
    request_url = origin + source.PickValueInList(["a", "b"])
    request_body = source.PickValueInList(["private-body-a", "private-body-b"])
    status = source.PickValueInList([200, 201, 206, 226, 304])
    entry = {
        "request": {"method": "GET", "url": request_url},
        "response": {"status": status, "content": {"text": request_body}},
    }
    raw = json.dumps({"log": {"version": "1.2", "entries": [entry]}}).encode()
    method = source.PickValueInList(["GET", "HEAD"])
    url = origin + source.PickValueInList(["a", "b"])
    body = source.PickValueInList(["private-body-a", "private-body-b"])
    digest = hashlib.sha256(body.encode()).hexdigest()
    rule = {"route_id": inventory[0], "url": url, "method": method, "body_sha256": digest}
    # Schema version 3 rules can also require a status or a browser document request.
    expected_status = source.PickValueInList([None, None, 200, 201])
    document = source.PickValueInList([None, None, False, True])
    if expected_status is not None:
        rule["expected_status"] = expected_status
    if document is not None:
        rule["require_document_request"] = document
    rules = [rule]
    # The other route has no matching request; its existence changes the declared inventory.
    for other in inventory[1:]:
        rules.append({**rule, "route_id": other, "url": origin + other})
    # The recorded request carries no Fetch Metadata, so a document rule cannot be met.
    reached = (method == "GET" and url == request_url and body == request_body and status in (200, 201)
               and expected_status in (None, status) and not document)
    fingerprint = {r["route_id"]: (r["method"], r["url"], body, expected_status, bool(document))
                   for r in rules}
    if source.ConsumeBool():
        for item in rules:
            item["body_sha256"] = item["body_sha256"].upper()
        rules.reverse()
    version = 1 if expected_status is None and document is None else 3
    return raw, {"routes": rules, "sha256": hashlib.sha256(raw).hexdigest()}, reached, fingerprint, version


def assessment(source, side):
    identity = {"project_id": "private-project-canary", "run_id": f"private-{side}-canary"}
    browser_ready = source.ConsumeBool()
    extension_ready = source.ConsumeBool()
    authenticated = source.ConsumeBool()
    needs_auth = source.PickValueInList([None, True, False])
    inventory = source.PickValueInList([
        ["private-route-canary"], ["private-alt-canary"],
        ["private-route-canary", "extra"], ["extra", "private-route-canary"],
    ])
    verified_route = source.ConsumeBool()
    in_scope = source.ConsumeBool()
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
                "in_scope": in_scope, "response_verified": verified_route,
            }],
        },
    }
    if needs_auth is not None:
        record["coverage"]["authentication_required"] = needs_auth
    if source.ConsumeBool():
        record["comparison_context"] = {
            key: source.PickValueInList([f"private-{key}-A", f"private-{key}-B"])
            for key in ("environment_id", "role_id", "policy_id")
        }
    scope = set(inventory)
    raw, fingerprint = None, None
    if source.ConsumeBool():
        raw, record["har"], reached, fingerprint, record["schema_version"] = captured_routes(source, inventory)
        del record["coverage"]["observations"]
    else:
        # An observation outside the declared scope never reaches a route.
        reached = verified_route and in_scope and "private-route-canary" in scope
    complete = (
        all((browser_ready, extension_ready, exhausted, reached))
        and len(inventory) == 1
        and (needs_auth is False or needs_auth is True and authenticated)
    )
    coverage = {
        "expected": len(inventory), "reached": int(reached),
        "status": "complete" if complete else "incomplete",
    }
    return record, expected, coverage, raw, fingerprint


def fuzz_comparison(data):
    source = atheris.FuzzedDataProvider(data)
    before, earlier, before_coverage, before_har, before_rules = assessment(source, "before")
    after, later, after_coverage, after_har, after_rules = assessment(source, "after")
    required = source.ConsumeBool()
    options = {"before_har": before_har, "after_har": after_har, "require_context": required}
    if source.ConsumeIntInRange(0, 7) == 7:
        record = source.PickValueInList([before, after])
        context = {"role_id": "viewer", "environment_id": "test", "policy_id": "one"}
        record["comparison_context"] = source.PickValueInList([
            None, [], {}, {"role_id": "viewer"}, {**context, "unrecognized": True},
            {**context, "role_id": "private fixture"}, {**context, "environment_id": True},
            {**context, "policy_id": "p" * 129},
        ])
        try:
            compare_assessments(before, after, **options)
        except ValueError:
            return
        raise AssertionError("A comparison accepted malformed declared context")
    result = compare_assessments(before, after, **options)
    assert result["before"]["assessment_id"] != result["after"]["assessment_id"]
    assert result["before"]["coverage"] == before_coverage
    assert result["after"]["coverage"] == after_coverage
    findings = result["findings"]
    assert len(findings) == len(earlier.keys() | later.keys())
    # Findings are documented as sorted by their stable identifier.
    identifiers = [row["finding_id"] for row in findings]
    assert identifiers == sorted(set(identifiers))
    assert {row["rule_id"]: (row["before"], row["after"]) for row in findings} == {
        rule: (earlier.get(rule), later.get(rule)) for rule in earlier.keys() | later.keys()
    }
    limits = set(result["comparison_limits"])
    assert ("finding_set_changed" in limits) == (earlier.keys() != later.keys())
    assert len(limits) == len(result["comparison_limits"])
    inventory_changed = set(before["coverage"]["expected_routes"]) != set(after["coverage"]["expected_routes"])
    assert ("route_inventory_changed" in limits) == inventory_changed
    assert ("evidence_source_changed" in limits) == ((before_har is None) != (after_har is None))
    same_capture = before_har is not None and before_har == after_har
    assert ("har_capture_reused" in limits) == same_capture
    changed_rules = False
    if before_rules is not None and after_rules is not None:
        shared = before_rules.keys() & after_rules.keys()
        changed_rules = any(before_rules[route] != after_rules[route] for route in shared)
    assert ("har_route_rules_changed" in limits) == changed_rules
    earlier_context, later_context = before.get("comparison_context"), after.get("comparison_context")
    paired = earlier_context is not None and later_context is not None
    missing = not paired and (required or earlier_context is not None or later_context is not None)
    assert ("comparison_context_missing" in limits) == missing
    for field, flag in (
        ("environment_id", "environment_changed"),
        ("role_id", "role_changed"),
        ("policy_id", "policy_changed"),
    ):
        assert (flag in limits) == (paired and earlier_context[field] != later_context[field])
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
    check_symmetry(result, before, after, options)


def mirrored(limit):
    for side, other in (("before_", "after_"), ("after_", "before_")):
        if limit.startswith(side):
            return other + limit.removeprefix(side)
    return limit


def check_symmetry(result, before, after, options):
    """Swapping the runs mirrors the result. Record order never changes it."""
    swapped = compare_assessments(
        after, before, before_har=options["after_har"], after_har=options["before_har"],
        require_context=options["require_context"],
    )
    assert (swapped["before"], swapped["after"]) == (result["after"], result["before"])
    assert [(row["finding_id"], row["rule_id"], row["after"], row["before"]) for row in swapped["findings"]] == [
        (row["finding_id"], row["rule_id"], row["before"], row["after"]) for row in result["findings"]
    ]
    assert sorted(map(mirrored, swapped["comparison_limits"])) == sorted(result["comparison_limits"])

    shuffled = []
    for record in (before, after):
        copy = json.loads(json.dumps(record))
        copy["findings"].reverse()
        if "har" in copy:
            copy["har"]["routes"].reverse()
        shuffled.append(copy)
    assert compare_assessments(*shuffled, **options) == result


if __name__ == "__main__":
    atheris.Setup(sys.argv, fuzz_comparison, enable_python_coverage=True)
    atheris.Fuzz()
