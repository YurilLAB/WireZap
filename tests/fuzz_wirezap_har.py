"""Optional Atheris target for private HAR parsing and route evidence."""

import base64
import hashlib
import json
from math import isfinite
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
# The documented JSON reader limits (tools/wirezap/json_input.py).
MAX_DEPTH, MAX_ITEMS, MAX_CONTAINERS, MAX_SLOTS = 128, 65_536, 131_072, 1_048_576
CLEAN_RESPONSE = {"status": 200, "content": {"text": BODY.decode()}}


def near_misses(method, url):
    """Return request lines a browser or proxy could record for a similar resource.

    The rules name the exact captured method and URL, so none of these may count.
    """
    origin = "https://fixture.invalid"
    path = url[len(origin):]
    return [
        (method, url + "?other"), (method, url + "?"), (method, url + "#top"), (method, url + "/"),
        (method.lower(), url), (method, "HTTPS://fixture.invalid" + path),
        (method, "https://FIXTURE.INVALID" + path), (method, "https://fixture.invalid:443" + path),
        (method, "https://fixture.invalid." + path), (method, "http://fixture.invalid" + path),
        (method, origin + "/." + path), (method, origin + path.replace("t", "%74", 1)),
        (method, " " + url), (method, url.replace("https://", "https://user@")),
    ]


def rules_for(data):
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "routes": [{
            "route_id": ROUTE,
            "method": "GET",
            "url": URL,
            "body_sha256": hashlib.sha256(BODY).hexdigest(),
        }],
    }


def within_reader_limits(document):
    """Check depth, width and finite numbers without the reader's byte scanner."""
    stack = [(document, 1)]
    containers = slots = 0
    while stack:
        value, depth = stack.pop()
        if isinstance(value, float) and not isfinite(value):
            return False
        if isinstance(value, (dict, list)):
            containers += 1
            slots += max(len(value), 1)
            if depth > MAX_DEPTH or max(len(value), 1) > MAX_ITEMS:
                return False
            children = value.values() if isinstance(value, dict) else value
            stack.extend((child, depth + 1) for child in children)
    return containers <= MAX_CONTAINERS and slots <= MAX_SLOTS


def parsed_envelope(data):
    """Independently apply the documented HAR envelope rules.

    Return the entries of an acceptable archive, or None and the documented
    error message. JSON syntax, duplicate fields, non-finite numbers and the
    reader limits are reported as "json" because their messages vary.
    """
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None, "json"
    unique = True

    def pairs(items):
        nonlocal unique
        result = dict(items)
        unique = unique and len(result) == len(items)
        return result

    try:
        document = json.loads(text, object_pairs_hook=pairs)
    except (ValueError, RecursionError):
        return None, "json"
    if not unique or not within_reader_limits(document):
        return None, "json"
    log = document.get("log") if isinstance(document, dict) else None
    if not isinstance(log, dict) or log.get("version") != "1.2":
        return None, "Expected a HAR 1.2 log"
    entries = log.get("entries")
    if not isinstance(entries, list):
        return None, "Missing HAR entries"
    for entry in entries:
        request = entry.get("request") if isinstance(entry, dict) else None
        if not isinstance(request, dict) or not all(
            isinstance(request.get(field), str) for field in ("method", "url")
        ):
            return None, "Invalid HAR request"
    return entries, None


def must_verify(entry):
    """A sufficient condition from the documented rules: a plain successful exact exchange."""
    request, response = entry["request"], entry.get("response")
    if (request["method"], request["url"]) != ("GET", URL) or not isinstance(response, dict):
        return False
    content = response.get("content")
    status = response.get("status")
    if (response.keys() - {"status", "statusText", "content", "cookies", "redirectURL", "comment"}
            or response.get("redirectURL", "") != ""
            or type(status) is not int or not 200 <= status <= 299 or status in (203, 204, 205, 206, 226)
            or not isinstance(content, dict)
            or content.keys() - {"text", "mimeType", "size", "comment", "encoding"}
            or content.get("encoding", "") != "" or content.get("text") != BODY.decode()):
        return False
    size = content.get("size", -1)
    return type(size) is int and (size == -1 or size > 0)


def fuzz_har(data):
    rules = rules_for(data)
    entries, error = parsed_envelope(data)
    try:
        observations, diagnostics = evaluate_har(data, rules, [ROUTE])
    except ValueError as rejection:
        assert entries is None, "A well-formed HAR 1.2 envelope was rejected"
        if error != "json":
            assert str(rejection) == error, (str(rejection), error)
        return
    assert entries is not None, f"A malformed HAR was accepted ({error})"
    check_raw_result(entries, observations, diagnostics)

    document = json.loads(data.decode("utf-8-sig"))
    # Breaking one documented envelope rule of an accepted archive gives that rule's error.
    log = document["log"]
    for broken, message in (
        ({**log, "version": "1.1"}, "Expected a HAR 1.2 log"),
        ({key: value for key, value in log.items() if key != "version"}, "Expected a HAR 1.2 log"),
        ({**log, "entries": {"0": entries}}, "Missing HAR entries"),
        ({**log, "entries": [*entries, {"request": {"method": "GET", "url": None}}]}, "Invalid HAR request"),
    ):
        raw = json.dumps({**document, "log": broken}).encode()
        try:
            evaluate_har(raw, rules_for(raw), [ROUTE])
        except ValueError as rejection:
            assert str(rejection) == message, (str(rejection), message)
        else:
            raise AssertionError(f"An archive without a valid envelope was accepted: {message}")

    # Equivalent-looking URLs and methods never count, wherever they appear.
    near = [{"request": {"method": method, "url": url}, "response": CLEAN_RESPONSE}
            for method, url in near_misses("GET", URL)]
    split = len(data) % (len(near) + 1)
    document["log"]["entries"] = near[:split] + entries + near[split:]
    raw = json.dumps(document).encode()
    assert evaluate_har(raw, rules_for(raw), [ROUTE]) == (observations, diagnostics)

    # A later plain exchange for the exact route verifies it without replacing an earlier one.
    document["log"]["entries"] = entries + [{"request": {"method": "GET", "url": URL},
                                             "response": CLEAN_RESPONSE}]
    raw = json.dumps(document).encode()
    extended, (row,) = evaluate_har(raw, rules_for(raw), [ROUTE])
    assert row == {"route_id": ROUTE, "status": "verified",
                   "observations": diagnostics[0]["observations"] + 1, "reasons": []}
    assert extended == (observations or [{"route_id": ROUTE, "response_status": 200,
                                          "in_scope": True, "response_verified": True}])


def check_raw_result(entries, observations, diagnostics):
    assert len(observations) <= 1
    count = sum(
        (entry["request"]["method"], entry["request"]["url"]) == ("GET", URL) for entry in entries
    )
    if any(must_verify(entry) for entry in entries):
        assert observations, "A plain successful exchange for the exact route did not count"
    diagnostic, = diagnostics
    assert set(diagnostic) == {"route_id", "status", "observations", "reasons"}
    assert diagnostic["route_id"] == ROUTE and diagnostic["observations"] == count
    reasons = diagnostic["reasons"]
    assert reasons == sorted(set(reasons)) and set(reasons) <= FAILURES
    if observations:
        assert diagnostic["status"] == "verified" and not reasons
        result, = observations
        status = result["response_status"]
        assert type(status) is int and 200 <= status <= 299 and status not in (203, 204, 205, 206, 226)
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


# Fields that Chrome, Firefox, Playwright and ZAP add without changing response evidence.
ENTRY_FIELDS = {
    "startedDateTime": "2026-12-08T00:00:00.000Z", "time": -1, "pageref": "page_1",
    "cache": {}, "serverIPAddress": "", "connection": "", "comment": "", "_priority": "VeryHigh",
    "_resourceType": "document", "_fromCache": "disk", "_initiator": {"type": "other"},
    "timings": {"blocked": -1, "dns": -1, "ssl": -1, "connect": -1, "send": 0, "wait": -1,
                "receive": -1, "_blocked_queueing": -1.5},
}
REQUEST_FIELDS = {"httpVersion": "http/2.0", "cookies": [], "queryString": [], "headersSize": -1,
                  "bodySize": 0, "comment": ""}
RESPONSE_FIELDS = {"statusText": "", "cookies": [], "_error": None, "comment": "",
                   "_fetchedViaServiceWorker": False}
# Entries that browsers record for other schemes. They never name an HTTP(S) route.
OTHER_SCHEMES = [
    {"request": {"method": "GET", "url": "data:text/plain,expected%20fixture"}, "response": CLEAN_RESPONSE},
    {"request": {"method": "GET", "url": "blob:https://fixture.invalid/7c1e"}, "response": CLEAN_RESPONSE},
    {"request": {"method": "GET", "url": "wss://fixture.invalid/start"}, "response": {"status": 101}},
    {"request": {"method": "GET", "url": "about:blank"}, "response": {"status": 0, "_error": ""}},
    {"request": {"method": "GET", "url": "chrome-extension://fixture/start"},
     "response": {"status": 0, "_error": "net::ERR_BLOCKED_BY_CLIENT"}},
]


def with_exporter_fields(entry):
    """Add the ignored fields without replacing any field that the variant already sets."""
    response = entry["response"]
    if isinstance(response, dict):
        response = {**RESPONSE_FIELDS, **response}
        if isinstance(response.get("content"), dict):
            response["content"] = {"mimeType": "text/plain", "comment": "", **response["content"]}
    return {**ENTRY_FIELDS, "request": {**REQUEST_FIELDS, **entry["request"]}, "response": response}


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
            ({"status": 203, "content": {"text": BODY.decode()}}, "status_transformed"),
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
        ([document, {"name": ":authority", "value": "fixture.invalid"}], None),
        ([document, {"name": ":authority", "value": "fixture.invalid:0443"}], None),
        ([document, {"name": ":authority", "value": "fixture.invalid:8443"}], "document_metadata_invalid"),
        ([document, {"name": ":authority", "value": "fixture.invalid:"}], "document_metadata_invalid"),
        ([document, {"name": ":authority", "value": "user@fixture.invalid"}], "document_metadata_invalid"),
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
        line = (method, url) if exact else source.PickValueInList(near_misses(method, url))
        entry = {"request": {"method": line[0], "url": line[1], "headers": headers}, "response": response}
        entries.append(with_exporter_fields(entry) if source.ConsumeBool() else entry)
        if source.ConsumeIntInRange(0, 3) == 0:
            entries.append(source.PickValueInList(OTHER_SCHEMES))
        if exact:
            counts[route] += 1
            if route == "page" and require_document and request_reason:
                failures[route].add(request_reason)
                continue
            qualified.add(route)
            if (route == "page" and page_status is not None and response["status"] != page_status
                    and reason not in ("status_transformed", "status_partial", "status_delta", "status_unsuccessful")):
                reason = "status_mismatch"
            if reason is None:
                first_verified.setdefault(route, response["status"])
            else:
                failures[route].add(reason)

    export = {"version": "1.2", "entries": entries, "browser": firefox}
    if native:
        export["creator"] = firefox
    if source.ConsumeBool():
        export["pages"] = [{"id": "page_1", "title": URL, "startedDateTime": "2026-12-08T00:00:00Z",
                            "pageTimings": {"onContentLoad": -1, "onLoad": -1}}]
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
