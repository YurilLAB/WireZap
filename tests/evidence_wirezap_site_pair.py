"""Corroborate a paired fixture's local HAR with its origin receipts before scoring."""

import base64
from collections import Counter
import hashlib

from fixture_wirezap_site_pair import (
    DOCUMENT_ROUTES, HELD_OUT, MARKERS, PROTECTED, RECEIPT_HEADER, ROUTES, _AUXILIARY,
    receipt_fetch_metadata,
)
from live_wirezap_spider_discovery import har_headers
from tools.wirezap.har import MAX_HAR_BYTES
from tools.wirezap.json_input import decode_json, read_bytes


class EvidenceError(ValueError):
    """Keep the public message fixed and limit diagnostics to fixture labels and counts."""

    def __init__(self, code, details=None):
        super().__init__(code)
        self.details = {} if details is None else details


def _route_label(path):
    return ROUTES.get(path, "auxiliary" if path in _AUXILIARY else "unknown")


def _method_label(method):
    return method if method in ("GET", "HEAD", "POST") else "other"


def _status_label(status):
    return status if type(status) is int and (status == 0 or 100 <= status <= 599) else "other"


def _missing_details(rows):
    routes, methods, statuses = Counter(), Counter(), Counter()
    for row in rows:
        routes[_route_label(row.path)] += 1
        methods[_method_label(row.method)] += 1
        statuses[str(_status_label(row.status))] += 1
    details = {"missing_count": min(len(rows), 99)}
    for key, counts in (("missing_by_route", routes), ("missing_by_method", methods), ("missing_by_status", statuses)):
        details[key] = {label: min(count, 99) for label, count in counts.items()}
    return details


def _field(headers, name):
    return [value.strip(" \t") for key, value in headers if key == name]


def _response_body(response):
    content = response["content"]
    text = content.get("text")
    encoding = content.get("encoding", "")
    if text is None and "text" not in content and content["size"] == 0 and encoding == "":
        return b""
    if not isinstance(text, str):
        raise EvidenceError("body_missing")
    if encoding == "base64":
        return base64.b64decode(text, validate=True)
    if encoding == "":
        return text.encode("utf-8")
    raise EvidenceError("body_encoding_invalid")


def _match_response(response, headers, origin):
    body = _response_body(response)
    compression = response["content"].get("compression", 0)
    sizes = (response.get("bodySize"), response["content"].get("size"))
    if (any(type(size) not in (int, float) or size != len(body) for size in sizes)
            or type(compression) not in (int, float) or compression != 0
            or hashlib.sha256(body).hexdigest() != origin.body_sha256):
        raise EvidenceError("body_mismatch")
    lengths = _field(headers, "content-length")
    if lengths != [str(origin.content_length)] or (origin.method != "HEAD" and origin.content_length != len(body)):
        raise EvidenceError("body_length_mismatch")
    if (_field(headers, "content-type") != [origin.media_type]
            or response["content"].get("mimeType") != origin.media_type
            or any(key in ("content-range", "content-encoding", "transfer-encoding") for key, _ in headers)):
        raise EvidenceError("response_headers_mismatch")
    if (_field(headers, "location") != ([origin.location] if origin.location else [])
            or response.get("redirectURL", "") != (origin.location or "")):
        raise EvidenceError("redirect_mismatch")
    if _field(headers, "x-content-type-options") != (["nosniff"] if origin.nosniff else []):
        raise EvidenceError("nosniff_mismatch")
    return body


def reused_copy(headers):
    """Tell whether WireZap answered a repeated crawl request with a response it had received.

    The fixtures never send Age, so the field marks a stored response (RFC 9111, section 5.1).
    A copy repeats the receipt of the origin exchange it came from.
    """
    ages = _field(headers, "age")
    if not ages:
        return False
    if len(ages) != 1 or not ages[0].isascii() or not ages[0].isdigit():
        raise EvidenceError("invalid_age")
    return True


def _grade(log, base, arrivals):
    if log["version"] != "1.2" or not isinstance(log["entries"], list):
        raise EvidenceError("invalid_har")
    receipts = {row.receipt: row for row in arrivals}
    if len(receipts) != len(arrivals):
        raise EvidenceError("duplicate_origin_receipt")
    consumed, copies = {}, []
    observed = {key: set() for key in ("http", "documents", "blocked", "control_arrivals", "findings")}
    missing_nosniff = set()
    for entry in log["entries"]:
        request, response = entry["request"], entry["response"]
        status = response["status"]
        url = request["url"]
        on_site = isinstance(url, str) and (url == base or url.startswith(base + "/"))
        target = (url[len(base):] or "/") if on_site else None
        details = {"route": _route_label(target), "method": _method_label(request.get("method")),
                   "status": _status_label(status)}
        if type(status) is not int:
            raise EvidenceError("status_mismatch", details)
        if any(response.get(key) not in (None, "") for key in ("_error", "_failureText")):
            raise EvidenceError("transfer_failed", details)
        headers = har_headers(response)
        if status == 0 and not headers:
            # SiteMap.createReference also makes empty GETs for intermediate nodes.
            # They supply no evidence and never consume an origin receipt.
            sizes = response.get("bodySize"), response["content"].get("size")
            if (request["method"] != "GET" or not on_site
                    or any(type(n) not in (int, float) or n != 0 for n in sizes)
                    or response.get("redirectURL", "") or _response_body(response) != b""):
                raise EvidenceError("invalid_seed", details)
            continue
        markers = _field(headers, RECEIPT_HEADER.lower())
        if len(markers) == 1 and reused_copy(headers):
            # Checked once every origin exchange is matched. A copy adds no evidence.
            copies.append((request, response, headers, status, target, details, markers[0]))
            continue
        if len(markers) != 1 or markers[0] not in receipts:
            if len(markers) == 1:
                state = "duplicate" if markers[0] in consumed else "unrecognized"
            else:
                state = "multiple" if markers else "absent"
            raise EvidenceError("unknown_or_repeated_receipt", {**details, "receipt_state": state})
        origin = consumed[markers[0]] = receipts.pop(markers[0])
        if target is None or hashlib.sha256(target.encode("latin-1")).hexdigest() != origin.target_sha256:
            raise EvidenceError("request_target_mismatch", {**details, "origin_route": _route_label(origin.path)})
        if request["method"] != origin.method or receipt_fetch_metadata(har_headers(request)) != origin.fetch_metadata:
            raise EvidenceError("request_metadata_mismatch", {**details, "origin_method": _method_label(origin.method)})
        if status != origin.status:
            raise EvidenceError("status_mismatch", {**details, "origin_status": _status_label(origin.status)})
        try:
            body = _match_response(response, headers, origin)
        except EvidenceError as error:
            raise EvidenceError(str(error), details) from None
        route = ROUTES.get(origin.path)
        if route in HELD_OUT:
            observed["control_arrivals"].add(route)
        if route is None or origin.method != "GET":
            continue
        if route in PROTECTED and not origin.authenticated:
            if status == 401 or (status == 303 and origin.location == "/login"):
                observed["blocked"].add(route)
            elif status == 200:
                raise EvidenceError("protected_response_without_session", details)
            continue
        if status != 200:
            continue
        observed["http"].add(route)
        if route in DOCUMENT_ROUTES and origin.destination == "document":
            observed["documents"].add(route)
        if route not in HELD_OUT:
            if not origin.nosniff:
                missing_nosniff.add(route)
            for rule, marker in MARKERS.items():
                if marker in body:
                    observed["findings"].add((rule, route))
    if receipts:
        raise EvidenceError("missing_exchange", _missing_details(receipts.values()))
    for request, response, headers, status, target, details, marker in copies:
        origin = consumed.get(marker)
        if origin is None:
            raise EvidenceError("unknown_or_repeated_receipt", {**details, "receipt_state": "copy_without_exchange"})
        if target is None or hashlib.sha256(target.encode("latin-1")).hexdigest() != origin.target_sha256:
            raise EvidenceError("request_target_mismatch", {**details, "origin_route": _route_label(origin.path)})
        # WireZap only reuses a complete 200 response to a GET.
        if request["method"] != "GET" or origin.method != "GET":
            raise EvidenceError("request_metadata_mismatch", {**details, "origin_method": _method_label(origin.method)})
        if status != 200 or origin.status != 200:
            raise EvidenceError("status_mismatch", {**details, "origin_status": _status_label(origin.status)})
        try:
            _match_response(response, headers, origin)
        except EvidenceError as error:
            raise EvidenceError(str(error), details) from None
    return observed, missing_nosniff


def verified_observations(har_path, base, arrivals):
    """Return fixed route/rule IDs and corroborated missing-header locations for this run."""
    try:
        with har_path.open("rb") as capture:
            document = decode_json(read_bytes(capture, MAX_HAR_BYTES), allow_bom=True)
        return _grade(document["log"], base, arrivals)
    except EvidenceError:
        raise
    except FileNotFoundError:
        raise EvidenceError("missing_capture") from None
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError):
        raise EvidenceError("invalid_har") from None
