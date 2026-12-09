"""Verify route observations against a recorded HAR 1.2 export."""

import base64
from collections import Counter, defaultdict
import hashlib
from ipaddress import IPv6Address
import re
from urllib.parse import urlsplit

from .json_input import decode_json
from .report import HTTP_METHOD


MAX_HAR_BYTES = 16 * 1024 * 1024
# A body-free Chrome export near MAX_HAR_BYTES has about 282,000 objects and arrays and 960,000
# values, beyond the default JSON budgets. Four times those budgets admits such captures. The
# densest input they allow decodes in under 90 MiB, less than a realistic 16 MiB capture needs.
HAR_STRUCTURE_SCALE = 4
_SHA256 = re.compile(r"[0-9a-fA-F]{64}")
_BAD_ROUTE_CHAR = re.compile(r"[^\x21-\x7e]|[\\#]")
_BAD_LOCATION = re.compile(r"[^A-Za-z0-9._~!$&'()*+;=:@/%?#\[\]-]|%(?![0-9A-Fa-f]{2})")
_HTTP_AUTHORITY = re.compile(r"(?:[A-Za-z0-9._~-]+|\[[A-Fa-f0-9:.]+\])(?::[0-9]+)?")
_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_REQUEST_PSEUDO_HEADERS = {":method", ":scheme", ":authority", ":path", ":protocol"}
_HEADER_CONTROL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")


def _digest(value):
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise ValueError("Expected a SHA-256 digest")
    return value.lower()


def _route_url(value):
    if not isinstance(value, str) or _BAD_ROUTE_CHAR.search(value):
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


def _expected_requests(routes, expected_routes, *, allow_status_constraint, allow_document_constraint):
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
        status = rule.get("expected_status")
        if "expected_status" in rule:
            if not allow_status_constraint:
                raise ValueError("An expected HAR status requires assessment schema version 2")
            if type(status) is not int or not 200 <= status <= 299 or status in (203, 206, 226):
                raise ValueError("Expected HAR status must be a full-response success status")
        document = rule.get("require_document_request", False)
        if "require_document_request" in rule and not allow_document_constraint:
            raise ValueError("A document request constraint requires assessment schema version 3")
        if type(document) is not bool:
            raise ValueError("Expected a boolean document request constraint")
        expected[key] = (route_id, _digest(rule.get("body_sha256")), status, document)
        route_ids.add(route_id)

    if len(expected_routes) != len(route_ids) or set(expected_routes) != route_ids:
        raise ValueError("HAR routes differ from the declared inventory")
    return expected


def _authority_matches(value, url):
    if not _HTTP_AUTHORITY.fullmatch(value):
        return False
    try:
        recorded = urlsplit("//" + value)
        default = 443 if url.scheme == "https" else 80
        host, expected = recorded.hostname, url.hostname
        if ":" in host and ":" in expected:
            host, expected = IPv6Address(host), IPv6Address(expected)
        port = default if recorded.port is None else recorded.port
        return host == expected and port == (url.port or default)
    except ValueError:
        return False


def _document_target_matches(request, metadata):
    # Exporters may omit the pseudo-headers. When retained they identify the
    # actual request target and must agree with the method and URL of the entry.
    url = urlsplit(request["url"])
    path = (url.path or "/") + ("?" + url.query if "?" in request["url"] else "")
    if request["method"] == "OPTIONS" and not url.path and "?" not in request["url"]:
        path = "*"
    return (metadata.get(":method", request["method"]) == request["method"]
            and metadata.get(":scheme", url.scheme).lower() == url.scheme
            and metadata.get(":path", path) == path
            and (":authority" not in metadata or _authority_matches(metadata[":authority"], url)))


def _document_request_failure(request):
    # Fetch Metadata is a property of this outgoing request. Response headers,
    # exporter resource types and the response media type cannot substitute.
    headers = request.get("headers", [])
    if not isinstance(headers, list):
        return "document_metadata_invalid"
    metadata = {}
    for field in headers:
        if not isinstance(field, dict):
            return "document_metadata_invalid"
        name, value = field.get("name"), field.get("value")
        if not isinstance(name, str) or not isinstance(value, str):
            return "document_metadata_invalid"
        if name not in _REQUEST_PSEUDO_HEADERS and not _HEADER_NAME.fullmatch(name):
            return "document_metadata_invalid"
        if _HEADER_CONTROL.search(value):
            return "document_metadata_invalid"
        key = name.lower()
        if key in _REQUEST_PSEUDO_HEADERS or key in ("sec-fetch-dest", "sec-fetch-mode", "sec-purpose", "purpose"):
            if key in metadata:
                return "document_metadata_invalid"
            metadata[key] = value if key in _REQUEST_PSEUDO_HEADERS else value.strip(" \t")
    if _REQUEST_PSEUDO_HEADERS.intersection(metadata) and not _document_target_matches(request, metadata):
        return "document_metadata_invalid"
    for key in ("sec-purpose", "purpose"):
        if key in metadata:
            if metadata[key].partition(";")[0].strip().lower() in ("prefetch", "prerender"):
                return "request_speculative"
            return "document_metadata_invalid"
    if "sec-fetch-dest" not in metadata:
        return "document_metadata_missing"
    if metadata["sec-fetch-dest"] != "document" or metadata.get("sec-fetch-mode", "navigate") != "navigate":
        return "request_not_document"
    return None


def _body_failure(response, body_sha256, *, body_forbidden, firefox_size, firefox_gzip):
    content = response.get("content")
    if not isinstance(content, dict):
        return "body_missing"

    content_size = content.get("size", -1)
    transfer_size = response.get("bodySize", -1) if firefox_size is None else firefox_size
    if any(type(size) is not int or size < -1 for size in (content_size, transfer_size)):
        return "body_inconsistent"
    if body_forbidden:
        compression = content.get("compression", 0)
        if max(content_size, transfer_size) > 0 or type(compression) is not int or compression != 0:
            return "body_inconsistent"

    text = content.get("text")
    if body_forbidden and "text" not in content and content_size == transfer_size == 0:
        # ZAP can omit text when Content-Type is absent. These two captured
        # sizes describe the exchange; Content-Length on HEAD describes a GET.
        text = ""
    if not isinstance(text, str):
        return "body_missing"
    encoding = content.get("encoding", "")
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
    if content_size >= 0 and not (firefox_gzip and firefox_size > 0):
        # HAR converts text to Unicode, so its original byte length can differ
        # from our UTF-8 digest input. Base64 preserves the captured bytes.
        if bool(content_size) != bool(body) or (encoding == "base64" and content_size != len(body)):
            return "body_inconsistent"
    if hashlib.sha256(body).hexdigest() != body_sha256:
        return "body_digest_mismatch"
    return None


def _is_location_reference(value):
    # Accept relative and HTTP(S) references. A raw comma is ambiguous when
    # an exporter has combined multiple Location fields.
    if _BAD_LOCATION.search(value):
        return False
    try:
        parts = urlsplit(value)
        if parts.scheme or value.startswith("//"):
            if parts.scheme not in ("", "http", "https"):
                return False
            if not _HTTP_AUTHORITY.fullmatch(parts.netloc) or parts.port == 0:
                return False
        elif ":" in parts.path.split("/", 1)[0]:
            return False
    except ValueError:
        return False
    return "#" not in parts.fragment and all(
        "[" not in part and "]" not in part for part in (parts.path, parts.query, parts.fragment)
    )


def _headers_and_body_failure(response, status, location, method, body_sha256, firefox_size):
    # ZAP also copies Location into redirectURL for newly created resources
    # and accepted jobs with a status monitor. Require one corroborating field.
    if location and (status not in (201, 202) or not _is_location_reference(location)):
        return "redirect_present"
    invalid = "redirect_present" if location else "headers_invalid"
    headers = response.get("headers", [])
    if not isinstance(headers, list):
        return invalid

    seen_status = False
    seen_location = False
    seen_range = False
    lengths = []
    encoded = transfer_coded = firefox_gzip = False
    for field in headers:
        if not isinstance(field, dict):
            return invalid
        name, value = field.get("name"), field.get("value")
        if not isinstance(name, str) or not isinstance(value, str):
            return invalid
        # Printable text has no forbidden controls. HTAB may exist in other values.
        if not value.isprintable() and _HEADER_CONTROL.search(value):
            return invalid
        normalized = name.lower()
        if normalized == ":status":
            if name != ":status" or seen_status or value != str(status):
                return "redirect_present" if location else "status_inconsistent"
            seen_status = True
            continue
        if not _HEADER_NAME.fullmatch(name):
            return invalid
        if normalized == "content-length":
            lengths.append(value)
        elif normalized == "transfer-encoding":
            transfer_coded = True
        elif normalized == "content-encoding" and value.strip(" \t").lower() != "identity":
            # Only the native gzip recording has been verified with both empty
            # and binary decoded bodies. Other encodings keep their size checks.
            if firefox_size is not None:
                firefox_gzip = not encoded and value.strip(" \t").lower() == "gzip"
            encoded = True
        elif normalized == "content-range":
            seen_range = True
        if location and normalized == "location":
            if seen_location or value != location:
                return "redirect_present"
            seen_location = True
    if location and not seen_location:
        return "redirect_present"
    # RFC 9110 defines Content-Range on 206 and 416, already excluded above.
    if seen_range:
        return "range_unexpected"
    body_forbidden = method in ("HEAD", "CONNECT") or status in (204, 205)
    if status in (204, 205) and lengths and method != "CONNECT":
        # A zero from an exporter agrees with an empty recording. A nonzero
        # declaration contradicts these statuses even when both HAR sizes are zero.
        length = _declared_length(lengths)
        if length is None:
            return "headers_invalid"
        if length != "0":
            return "body_inconsistent"
    if not body_forbidden and lengths and not transfer_coded:
        failure = _fixed_length_failure(response, lengths, encoded, firefox_size)
        if failure:
            return failure
    return _body_failure(response, body_sha256, body_forbidden=body_forbidden,
                         firefox_size=firefox_size, firefox_gzip=firefox_gzip)


def _declared_length(fields):
    length = None
    for field in fields:
        # RFC 9112 allows repeated identical decimal values, including a
        # combined field. Iterate comma-separated items without copying a list.
        items = (m.group() for m in re.finditer(r"[^,]+", field)) if "," in field else (field,)
        for item in items:
            value = item.strip(" \t")
            if not value:
                continue
            if not value.isascii() or not value.isdecimal():
                return None
            value = value.lstrip("0") or "0"
            if length is not None and value != length:
                return None
            length = value
    return length


def _cached_transfer(response):
    size = response.get("_transferSize")
    return type(size) is int and size == 0


# WireZap names itself in Cache-Status when it answers a repeated crawl request
# with a response it received earlier (RFC 9211). Earlier preview builds only
# left this note in ZAP's export.
_REUSING_CACHE = "WireZap"
_LEGACY_REUSE_NOTE = "WireZap reused the response received at "


def _list_items(value):
    """Split a structured field list into members and their parameters (RFC 8941)."""
    members, member, item, quoted, escaped = [], [], [], False, False
    for char in value:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
            item.append(char)
        elif char == '"':
            quoted = True
            item.append(char)
        elif char == ";":
            member.append("".join(item).strip(" \t"))
            item = []
        elif char == ",":
            member.append("".join(item).strip(" \t"))
            members.append(member)
            member, item = [], []
        else:
            item.append(char)
    member.append("".join(item).strip(" \t"))
    members.append(member)
    return members


def _reused_by_wirezap(response):
    headers = response.get("headers")
    if not isinstance(headers, list):
        return False
    for field in headers:
        if not isinstance(field, dict) or not isinstance(field.get("value"), str):
            continue
        if not isinstance(field.get("name"), str) or field["name"].lower() != "cache-status":
            continue
        for name, *parameters in _list_items(field["value"]):
            if len(name) >= 2 and name[0] == name[-1] == '"':
                name = name[1:-1]
            if name == _REUSING_CACHE and any(
                parameter in ("hit", "hit=?1") for parameter in parameters
            ):
                return True
    return False


def _evidence_source(entry, response):
    """Tell whether an exchange reached the origin or repeats a stored response.

    A Cache-Status member from WireZap, even one an origin sent itself, marks a
    reused copy: the result can only understate fresh evidence.
    """
    note = entry.get("_zapMessageNote")
    if _reused_by_wirezap(response) or (
        isinstance(note, str) and note.startswith(_LEGACY_REUSE_NOTE)
    ):
        return "reused_copy"
    from_cache = entry.get("_fromCache")
    if (isinstance(from_cache, str) and from_cache) or _cached_transfer(response):
        return "browser_cache"
    return "origin"


def _fixed_length_failure(response, fields, encoded, firefox_size):
    received = response.get("bodySize") if firefox_size is None else firefox_size
    if type(received) is int and received >= 0 and len(fields) == 1 and fields[0] == str(received):
        return None
    version = response.get("httpVersion")
    if firefox_size is None and (not isinstance(version, str) or version.upper() not in ("HTTP/1.0", "HTTP/1.1")):
        return None
    length = _declared_length(fields)
    if length is None:
        return "headers_invalid"

    # HAR bodySize measures the transfer. Text and content.size can describe
    # decoded or transcoded data instead. A cache may supply the entire body.
    transferred = response.get("_transferSize")
    if type(received) is not int or received < 0 or _cached_transfer(response):
        return None
    content = response.get("content")
    decoded = content.get("size") if isinstance(content, dict) else None
    if firefox_size is None and received == 0 and (decoded != 0 or type(transferred) is not int or transferred <= 0):
        # A revalidation can transfer headers and reuse a cached representation.
        return None
    if firefox_size is None and encoded and (type(decoded) is not int or decoded < 0 or decoded == received):
        # The exporter may have used the decoded size for both size fields.
        return None
    # Decimal text also handles a declared length too large for int conversion.
    actual = str(received)
    if (len(actual), actual) < (len(length), length):
        return "body_inconsistent"
    return None


def _firefox_wire_size(response):
    # Firefox DevTools can report header + payload bytes in bodySize and the
    # encoded payload size in content.size, even when its text is decompressed.
    content = response.get("content")
    if response.get("httpVersion") != "HTTP/1" or not isinstance(content, dict):
        return None
    size, headers, total = content.get("size"), response.get("headersSize"), response.get("bodySize")
    if (type(size) is int and size >= 0 and type(headers) is int and headers > 0
            and type(total) is int and total == headers + size and not _cached_transfer(response)):
        return size
    return None


def _response_failure(method, response, body_sha256, expected_status, native_firefox):
    if not isinstance(response, dict):
        return "response_missing"
    status = response.get("status")
    if type(status) is not int or not 100 <= status <= 599:
        return "status_invalid"
    if not 200 <= status <= 299:
        return "status_unsuccessful"
    if status == 203:
        # A transforming proxy modified the origin server's response (RFC 9110, section 15.3.4).
        return "status_transformed"
    if status == 206:
        return "status_partial"
    if status == 226:
        return "status_delta"
    if expected_status is not None and status != expected_status:
        return "status_mismatch"
    # Playwright and Chromium HAR exporters can record a transport failure
    # after receiving successful response headers.
    for field in ("_failureText", "_error"):
        error = response.get(field)
        if error is not None and not isinstance(error, str):
            return "transfer_status_invalid"
        if error:
            return "transfer_failed"
    redirect = response.get("redirectURL", "")
    if not isinstance(redirect, str):
        return "redirect_invalid"
    firefox_size = _firefox_wire_size(response) if native_firefox else None
    return _headers_and_body_failure(response, status, redirect, method, body_sha256, firefox_size)


def evaluate_har(raw, specification, expected_routes, *, allow_status_constraint=True,
                 allow_document_constraint=True):
    """Return verified observations and private diagnostics for the declared routes.

    Count exact method and URL matches, retaining the first exchange that meets
    its request and response requirements. An exchange that reached the origin
    replaces a verified copy of a stored response. An unverified route records
    the first failure of each matching entry. Diagnostics follow the expected
    inventory order.
    """
    if not isinstance(raw, bytes) or len(raw) > MAX_HAR_BYTES or not isinstance(specification, dict):
        raise ValueError("Invalid HAR input")
    if hashlib.sha256(raw).hexdigest() != _digest(specification.get("sha256")):
        raise ValueError("HAR digest differs from the recorded digest")
    expected = _expected_requests(
        specification.get("routes"), expected_routes, allow_status_constraint=allow_status_constraint,
        allow_document_constraint=allow_document_constraint,
    )

    document = decode_json(
        raw, allow_bom=True, structure_scale=HAR_STRUCTURE_SCALE, allow_lone_surrogates=True
    )
    log = document.get("log") if isinstance(document, dict) else None
    if not isinstance(log, dict) or log.get("version") != "1.2":
        raise ValueError("Expected a HAR 1.2 log")
    entries = log.get("entries")
    if not isinstance(entries, list):
        raise ValueError("Missing HAR entries")
    creator, browser = log.get("creator"), log.get("browser")
    native_firefox = (isinstance(creator, dict) and isinstance(browser, dict)
                      and creator.get("name") == browser.get("name") == "Firefox"
                      and isinstance(creator.get("version"), str) and bool(creator["version"])
                      and creator["version"] == browser.get("version"))

    verified, sources = {}, {}
    matched = Counter()
    eligible_requests = set()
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
        route_id, body_sha256, expected_status, require_document = match
        matched[route_id] += 1
        if sources.get(route_id) == "origin":
            continue
        if require_document:
            failure = _document_request_failure(request)
            if failure:
                failures[route_id].add(failure)
                continue
        eligible_requests.add(route_id)
        response = entry.get("response")
        failure = _response_failure(method, response, body_sha256, expected_status, native_firefox)
        if failure:
            failures[route_id].add(failure)
            continue
        source = _evidence_source(entry, response)
        if route_id in verified and source != "origin":
            continue
        sources[route_id] = source
        verified[route_id] = {
            "route_id": route_id,
            "response_status": response["status"],
            "in_scope": True,
            "response_verified": True,
        }
        if source != "origin":
            verified[route_id]["evidence_source"] = source

    diagnostics = []
    for route_id in expected_routes:
        count = matched[route_id]
        if route_id in verified:
            status, reasons = "verified", []
        elif count:
            status = "response_not_verified" if route_id in eligible_requests else "document_request_not_verified"
            reasons = sorted(failures[route_id])
        else:
            status, reasons = "request_not_seen", []
        row = {"route_id": route_id, "status": status, "observations": count, "reasons": reasons}
        if sources.get(route_id, "origin") != "origin":
            row["evidence"] = sources[route_id]
        diagnostics.append(row)
    return list(verified.values()), diagnostics


def observations_from_har(raw, specification, expected_routes):
    """Derive coverage from the exact archive and the declared route proofs."""
    observations, _ = evaluate_har(raw, specification, expected_routes)
    return observations
