"""Classify the result of an offline finding verification."""


_REQUIRED_CHECKS = (
    ("target_matched", "target_not_confirmed"),
    ("scope_matched", "scope_not_confirmed"),
    ("identity_matched", "identity_not_confirmed"),
    ("rule_matched", "rule_not_confirmed"),
    ("rule_executed", "rule_execution_not_confirmed"),
    ("processing_complete", "processing_not_confirmed"),
    ("response_verified", "response_not_confirmed"),
)


def verify_finding(data: dict) -> dict:
    """Classify recorded assertions about a single finding.

    The caller supplies the build, scope, identity, rule, and response checks
    as booleans. A successful response alone does not verify the intended page.
    Both positive and negative outcomes require all prerequisites and an
    explicit evidence observation.
    """
    if not isinstance(data, dict):
        raise ValueError("Finding verification evidence must be an object")

    reasons = [
        reason for key, reason in _REQUIRED_CHECKS if data.get(key) is not True
    ]
    status = data.get("response_status")
    if type(status) is not int or not 200 <= status <= 299:
        reasons.append("successful_response_not_confirmed")
    elif status == 203:
        # A transforming proxy modified the origin server's response (RFC 9110, section 15.3.4).
        reasons.append("origin_response_not_confirmed")
    elif status in (206, 226):
        reasons.append("complete_response_not_confirmed")

    evidence = data.get("evidence_observed")
    if type(evidence) is not bool:
        reasons.append("evidence_observation_not_confirmed")

    if reasons:
        return {"result": "inconclusive", "reasons": reasons}

    result = "reproduced" if evidence else "did_not_reproduce"
    return {"result": result, "reasons": []}
