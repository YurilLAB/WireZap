"""Optional Atheris target for private HAR parsing and route evidence."""

import base64
import hashlib
import json
import sys

if not __debug__:
    raise SystemExit("HAR fuzzing requires Python assertions. Run without -O or PYTHONOPTIMIZE.")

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
    "headers_invalid", "status_inconsistent", "range_unexpected", "status_mismatch",
    "transfer_failed", "transfer_status_invalid",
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
        if any(response.get(field) not in (None, "") for field in ("_failureText", "_error")):
            return False
        content = response["content"]
        text = content["text"]
        encoding = content.get("encoding", "")
        has_body = encoding == "" and text == BODY.decode()
        if encoding == "base64":
            has_body = base64.b64decode(text, validate=True) == BODY
        redirect = response.get("redirectURL", "")
        headers = response.get("headers", [])
        if not isinstance(headers, list):
            return False
        pseudo = [h["value"] for h in headers if h["name"].lower() == ":status"]
        if (pseudo and pseudo != [str(status)]) or any(
            h["name"].lower() == "content-range" for h in headers
        ):
            return False
        if redirect:
            locations = [
                header.get("value") for header in headers if isinstance(header, dict)
                and isinstance(header.get("name"), str) and header["name"].lower() == "location"
            ]
            if status not in (201, 202) or locations != [redirect]:
                return False
        return (
            (request.get("method"), request.get("url")) == ("GET", URL)
            and type(response["status"]) is int and response["status"] == status
            and type(redirect) is str and has_body
        )
    except (AttributeError, KeyError, TypeError, ValueError):
        return False


def fuzz_structured_har(data):
    """Check exact outcomes for competing visits, shared URLs and bodyless captures."""
    source = atheris.FuzzedDataProvider(data)
    binary = source.ConsumeBytes(source.ConsumeIntInRange(1, 16)) or b"\xff"
    created = {
        "status": 201, "redirectURL": "/items/one", "content": {"text": BODY.decode()},
        "headers": [{"name": "location", "value": "/items/one"}],
    }
    fixed = {
        "status": 200, "httpVersion": "HTTP/1.1", "bodySize": len(BODY),
        "headers": [{"name": "Content-Length", "value": str(len(BODY))}],
        "content": {"text": BODY.decode(), "size": len(BODY)},
    }
    firefox = {"name": "Firefox", "version": "153.0"}
    native = source.ConsumeBool()
    wire = len(binary) + 20
    headers_size = source.ConsumeIntInRange(100, 800)
    compressed = {
        "status": 200, "httpVersion": "HTTP/1", "headersSize": headers_size,
        "bodySize": headers_size + wire, "content": {
            "size": wire, "encoding": "base64", "text": base64.b64encode(binary).decode(),
        },
    }
    encoded = {"name": "Content-Encoding", "value": "gzip"}
    options = [
        ("page", "GET", URL, BODY, [
            ({"status": 200, "content": {"text": BODY.decode()}}, None),
            ({"status": 201, "content": {"text": BODY.decode()}}, None),
            (created, None),
            ({**created, "status": 202}, None),
            ({**created, "status": 202, "headers": created["headers"] * 2}, "redirect_present"),
            (fixed, None),
            ({**fixed, "headers": [{"name": "Content-Length", "value": str(len(BODY) + 1)}]}, "body_inconsistent"),
            ({**fixed, "headers": [{"name": "Content-Length", "value": "1234, 01234"}]}, "body_inconsistent"),
            ({**fixed, "headers": [{"name": "Content-Length", "value": "1, 2"}]}, "headers_invalid"),
            ({**fixed, "bodySize": 0, "_transferSize": 0}, None),
            ({**fixed, "bodySize": len(BODY) - 1, "_transferSize": False}, "body_inconsistent"),
            ({**fixed, "bodySize": len(BODY) - 1, "_transferSize": 0.0}, "body_inconsistent"),
            ({"status": 200, "_failureText": "aborted", "content": {"text": BODY.decode()}}, "transfer_failed"),
            ({"status": 200, "_error": [], "content": {"text": BODY.decode()}}, "transfer_status_invalid"),
            ({"status": 202, "headers": [{"name": ":status", "value": "202"}],
              "content": {"text": BODY.decode()}}, None),
            ({"status": 200, "headers": [{"name": ":status", "value": "503"}],
              "content": {"text": BODY.decode()}}, "status_inconsistent"),
            ({"status": 200, "headers": [None], "content": {"text": BODY.decode()}}, "headers_invalid"),
            ({"status": 200, "headers": [{"name": "Content-Range", "value": "bytes 0-5/12"}],
              "content": {"text": BODY.decode()}}, "range_unexpected"),
            ({**created, "headers": [{"name": "Location", "value": "/items/two"}]}, "redirect_present"),
            ({**created, "headers": created["headers"] * 2}, "redirect_present"),
            ({**created, "status": 200}, "redirect_present"),
            ({**created, "status": 302}, "status_unsuccessful"),
            ({"status": 206, "content": {"text": BODY.decode()}}, "status_partial"),
            ({"status": 226, "content": {"text": BODY.decode()}}, "status_delta"),
            ({"status": 200, "bodySize": 0, "content": {"size": 0}}, "body_missing"),
            ({"status": 200, "content": {"text": "other fixture"}}, "body_digest_mismatch"),
        ]),
        ("headers", "HEAD", URL, b"", [
            ({"status": 200, "content": {"text": ""}}, None),
            ({"status": 204, "content": {"text": ""}}, None),
            ({"status": 200, "bodySize": 0, "content": {"size": 0}}, None),
            ({"status": 205, "bodySize": 0, "content": {"size": 0}}, None),
            ({"status": 200, "content": {"size": 0}}, "body_missing"),
            ({"status": 200, "content": {"text": "other fixture"}}, "body_inconsistent"),
        ]),
        ("binary", "GET", URL + "/binary", binary, [
            ({**compressed, "headers": [encoded, {"name": "Content-Length", "value": str(wire)}]},
             None if native else "body_inconsistent"),
            ({**compressed, "headers": [encoded, {"name": "Content-Length", "value": str(wire + 37)}]},
             "body_inconsistent"),
            ({"status": 200, "content": {
                "encoding": "base64", "text": base64.b64encode(binary).decode(), "size": len(binary),
            }}, None),
            ({"status": 200, "content": {"encoding": "base64", "text": "*"}}, "body_encoding_invalid"),
            ({"status": 200, "content": {
                "encoding": "base64", "text": base64.b64encode(binary).decode(), "size": len(binary) + 1,
            }}, "body_inconsistent"),
            ({"status": 200, "redirectURL": "/elsewhere"}, "redirect_present"),
        ]),
    ]
    if source.ConsumeBool():
        options.reverse()
    page_status = source.PickValueInList([None, 200, 201, 202])
    require_document = source.ConsumeBool()
    document = {"name": "Sec-Fetch-Dest", "value": "document"}
    metadata = [
        ([document], None), ([], "document_metadata_missing"),
        ([document, {"name": ":path", "value": "/start"}], None),
        ([document, {"name": ":authority", "value": "FIXTURE.INVALID:443"}], None),
        ([document, {"name": ":scheme", "value": "http"}], "document_metadata_invalid"),
        ([document, {"name": ":authority", "value": "other.invalid"}], "document_metadata_invalid"),
        ([document, {"name": ":path", "value": "/other"}], "document_metadata_invalid"),
        ([document, {"name": ":method", "value": "POST"}], "document_metadata_invalid"),
        ([{"name": "Sec-Fetch-Dest", "value": "iframe"}], "request_not_document"),
        ([document, document], "document_metadata_invalid"),
        ([document, {"name": "Sec-Purpose", "value": "prefetch;prerender"}], "request_speculative"),
    ]
    qualified = set()
    entries = []
    first_verified = {}
    counts = {route: 0 for route, *_ in options}
    failures = {route: set() for route in counts}
    for _ in range(source.ConsumeIntInRange(0, 8)):
        route, method, url, _, variants = source.PickValueInList(options)
        response, reason = source.PickValueInList(variants)
        exact = source.ConsumeBool()
        headers, request_reason = source.PickValueInList(metadata)
        request = {"method": method, "url": url if exact else url + "?other", "headers": headers}
        entries.append({"request": request, "response": response})
        if exact:
            counts[route] += 1
            if route == "page" and require_document and request_reason:
                failures[route].add(request_reason)
                continue
            qualified.add(route)
            if (route == "page" and page_status is not None and response["status"] != page_status
                    and reason not in ("status_partial", "status_delta", "status_unsuccessful")):
                reason = "status_mismatch"
            if reason is None:
                first_verified.setdefault(route, response["status"])
            else:
                failures[route].add(reason)

    export = {"version": "1.2", "entries": entries, "browser": firefox}
    if native:
        export["creator"] = firefox
    raw = json.dumps({"log": export}).encode()
    rules = {"sha256": hashlib.sha256(raw).hexdigest(), "routes": [
        {"route_id": route, "method": method, "url": url, "body_sha256": hashlib.sha256(body).hexdigest()}
        for route, method, url, body, _ in options
    ]}
    page_rule = next(rule for rule in rules["routes"] if rule["route_id"] == "page")
    page_rule["require_document_request"] = require_document
    if page_status is not None:
        page_rule["expected_status"] = page_status
    observations, diagnostics = evaluate_har(raw, rules, list(counts))
    assert observations == [
        {"route_id": route, "response_status": status, "in_scope": True, "response_verified": True}
        for route, status in first_verified.items()
    ]
    expected = []
    for route, count in counts.items():
        if route in first_verified:
            status, reasons = "verified", []
        elif count:
            status = "response_not_verified" if route in qualified else "document_request_not_verified"
            reasons = sorted(failures[route])
        else:
            status, reasons = "request_not_seen", []
        expected.append({"route_id": route, "status": status, "observations": count, "reasons": reasons})
    assert diagnostics == expected


if __name__ == "__main__":
    target = fuzz_har
    if "--structured" in sys.argv:
        sys.argv.remove("--structured")
        target = fuzz_structured_har
    atheris.Setup(sys.argv, target, enable_python_coverage=True)
    atheris.Fuzz()
