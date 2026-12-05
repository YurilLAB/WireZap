"""Verify route observations against a recorded HAR 1.2 export."""

import base64
from collections import Counter, defaultdict
import hashlib
import re
from urllib.parse import urlsplit

from .json_input import decode_json
from .report import HTTP_METHOD


MAX_HAR_BYTES = 16 * 1024 * 1024
_SHA256 = re.compile(r"[0-9a-fA-F]{64}")


def _digest(value):
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise ValueError("Expected a SHA-256 digest")
    return value.lower()


def _route_url(value):
    if not isinstance(value, str) or any(
        not 33 <= ord(char) <= 126 or char in "\\#" for char in value
    ):
        raise ValueError("Expected an absolute HTTP(S) route URL")
    try:
        parsed = urlsplit(value)
        valid = (
            parsed.scheme in ("http", "https")
            and parsed.hostname
            and parsed.username is None
            and not parsed.netloc.endswith(":")
            and parsed.port != 0
        )
    except ValueError:
        valid = False
    if not valid:
        raise ValueError("Expected an absolute HTTP(S) route URL")
    return value


def _expected_requests(routes, expected_routes):
    if (
        not isinstance(routes, list)
        or not isinstance(expected_routes, list)
        or any(not isinstance(route, str) or not route.strip() for route in expected_routes)
    ):
        raise ValueError("Invalid HAR route inventory")

    expected = {}
    route_ids = set()
    for rule in routes:
        if not isinstance(rule, dict):
            raise ValueError("Invalid HAR route rule")
        route_id = rule.get("route_id")
        method = rule.get("method")
        if (
            not isinstance(route_id, str)
            or not route_id.strip()
            or not isinstance(method, str)
            or not HTTP_METHOD.fullmatch(method)
        ):
            raise ValueError("Invalid HAR route rule")
        key = (method, _route_url(rule.get("url")))
        if key in expected or route_id in route_ids:
            raise ValueError("Duplicate HAR route rule")
        expected[key] = (route_id, _digest(rule.get("body_sha256")))
        route_ids.add(route_id)

    if len(expected_routes) != len(route_ids) or set(expected_routes) != route_ids:
        raise ValueError("HAR routes differ from the declared inventory")
    return expected


def _body_failure(response, body_sha256, *, body_forbidden):
    content = response.get("content")
    if not isinstance(content, dict) or not isinstance(content.get("text"), str):
        return "body_missing"
    encoding = content.get("encoding", "")
    text = content["text"]
    try:
        if encoding == "base64":
            body = base64.b64decode(text, validate=True)
        elif encoding == "":
            body = text.encode("utf-8")
        else:
            return "body_encoding_invalid"
    except ValueError:
        return "body_encoding_invalid"
    if body_forbidden and body:
        return "body_inconsistent"
    if hashlib.sha256(body).hexdigest() != body_sha256:
        return "body_digest_mismatch"
    return None


def _response_failure(method, response, body_sha256):
    if not isinstance(response, dict):
        return "response_missing"
    status = response.get("status")
    if type(status) is not int or not 100 <= status <= 599:
        return "status_invalid"
    if not 200 <= status <= 299:
        return "status_unsuccessful"
    if status == 206:
        return "status_partial"
    if status == 226:
        return "status_delta"
    redirect = response.get("redirectURL", "")
    if not isinstance(redirect, str):
        return "redirect_invalid"
    if redirect:
        return "redirect_present"
    # RFC 9110 prohibits response content in these cases.
    return _body_failure(
        response, body_sha256, body_forbidden=method == "HEAD" or status in (204, 205),
    )


def evaluate_har(raw, specification, expected_routes):
    """Return verified observations and private diagnostics for the declared routes.

    Count exact request matches, retaining the first verified response in capture
    order. A route without a verified response records the distinct first failures
    of its matching entries. Diagnostics follow the expected inventory order.
    """
    if not isinstance(raw, bytes) or len(raw) > MAX_HAR_BYTES or not isinstance(specification, dict):
        raise ValueError("Invalid HAR input")
    if hashlib.sha256(raw).hexdigest() != _digest(specification.get("sha256")):
        raise ValueError("HAR digest differs from the recorded digest")
    expected = _expected_requests(specification.get("routes"), expected_routes)

    document = decode_json(raw, allow_bom=True)
    log = document.get("log") if isinstance(document, dict) else None
    if not isinstance(log, dict) or log.get("version") != "1.2":
        raise ValueError("Expected a HAR 1.2 log")
    entries = log.get("entries")
    if not isinstance(entries, list):
        raise ValueError("Missing HAR entries")

    verified = {}
    matched = Counter()
    failures = defaultdict(set)
    for entry in entries:
        request = entry.get("request") if isinstance(entry, dict) else None
        if not isinstance(request, dict):
            raise ValueError("Invalid HAR request")
        method, url = request.get("method"), request.get("url")
        if not isinstance(method, str) or not isinstance(url, str):
            raise ValueError("Invalid HAR request")
        match = expected.get((method, url))
        if match is None:
            continue
        route_id, body_sha256 = match
        matched[route_id] += 1
        if route_id in verified:
            continue
        response = entry.get("response")
        failure = _response_failure(method, response, body_sha256)
        if failure:
            failures[route_id].add(failure)
            continue
        verified[route_id] = {
            "route_id": route_id,
            "response_status": response["status"],
            "in_scope": True,
            "response_verified": True,
        }

    diagnostics = []
    for route_id in expected_routes:
        count = matched[route_id]
        if route_id in verified:
            status, reasons = "verified", []
        elif count:
            status, reasons = "response_not_verified", sorted(failures[route_id])
        else:
            status, reasons = "request_not_seen", []
        diagnostics.append(
            {"route_id": route_id, "status": status, "observations": count, "reasons": reasons}
        )
    return list(verified.values()), diagnostics


def observations_from_har(raw, specification, expected_routes):
    """Derive coverage from the exact archive and the declared route proofs."""
    observations, _ = evaluate_har(raw, specification, expected_routes)
    return observations
