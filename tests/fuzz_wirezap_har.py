"""Optional Atheris target for private HAR parsing and route evidence."""

import base64
import hashlib
import json
import sys

import atheris

with atheris.instrument_imports():
    from tools.wirezap.har import evaluate_har


URL = "https://fixture.invalid/start"
BODY = b"expected fixture"
ROUTE = "start"
FAILURES = {
    "response_missing", "status_invalid", "status_unsuccessful", "status_partial",
    "status_delta", "redirect_present", "redirect_invalid", "body_missing",
    "body_encoding_invalid", "body_digest_mismatch", "body_inconsistent",
}


def fuzz_har(data):
    rules = {
        "sha256": hashlib.sha256(data).hexdigest(),
        "routes": [{
            "route_id": ROUTE,
            "method": "GET",
            "url": URL,
            "body_sha256": hashlib.sha256(BODY).hexdigest(),
        }],
    }
    try:
        observations, diagnostics = evaluate_har(data, rules, [ROUTE])
    except (ValueError, RecursionError, OverflowError):
        return
    assert len(observations) <= 1
    entries = json.loads(data)["log"]["entries"]
    count = sum(
        (entry["request"]["method"], entry["request"]["url"]) == ("GET", URL) for entry in entries
    )
    diagnostic, = diagnostics
    assert set(diagnostic) == {"route_id", "status", "observations", "reasons"}
    assert diagnostic["route_id"] == ROUTE and diagnostic["observations"] == count
    reasons = diagnostic["reasons"]
    assert reasons == sorted(set(reasons)) and set(reasons) <= FAILURES
    if observations:
        assert diagnostic["status"] == "verified" and not reasons
        result, = observations
        status = result["response_status"]
        assert type(status) is int and 200 <= status <= 299 and status not in (204, 205, 206, 226)
        assert result == {
            "route_id": ROUTE,
            "response_status": status,
            "in_scope": True,
            "response_verified": True,
        }
        assert any(corroborates(entry, status) for entry in entries)
    elif count:
        assert diagnostic["status"] == "response_not_verified" and reasons
    else:
        assert diagnostic["status"] == "request_not_seen" and not reasons


def corroborates(entry, status):
    request = entry["request"]
    try:
        response = entry["response"]
        content = response["content"]
        text = content["text"]
        encoding = content.get("encoding", "")
        has_body = encoding == "" and text == BODY.decode()
        if encoding == "base64":
            has_body = base64.b64decode(text, validate=True) == BODY
        return (
            (request.get("method"), request.get("url")) == ("GET", URL)
            and type(response["status"]) is int and response["status"] == status
            and response.get("redirectURL", "") == "" and has_body
        )
    except (AttributeError, KeyError, TypeError, ValueError):
        return False


if __name__ == "__main__":
    atheris.Setup(sys.argv, fuzz_har, enable_python_coverage=True)
    atheris.Fuzz()
