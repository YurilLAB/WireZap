"""Summarize recorded browser crawl evidence without contacting the target."""

_STOP_REASONS = {
    "time_limit": "time_limit_reached",
    "depth_limit": "depth_limit_reached",
    "scope_limit": "scope_limit_reached",
    "error": "crawl_error",
    "cancelled": "crawl_cancelled",
}

# Automation job names and add-on IDs are different namespaces. Client Side
# Integration can also register the legacy job when the AJAX add-on is absent.
_JOB_PROVIDERS = {
    "spider": ("spider",),
    "spiderAjax": ("spiderAjax", "client"),
    "spiderClient": ("client",),
}


def observed_spider_provider(coverage):
    run = coverage.get("spider_run", {})
    if not isinstance(run, dict) or run.keys() - {"job", "started_by"}:
        raise ValueError("Invalid spider run fields")
    job, provider = run.get("job"), run.get("started_by")
    if "job" in run and (not isinstance(job, str) or job not in _JOB_PROVIDERS):
        raise ValueError("Invalid spider job")
    if "started_by" in run and provider not in ("spider", "spiderAjax", "client"):
        raise ValueError("Invalid spider provider")
    return provider if provider in _JOB_PROVIDERS.get(job, ()) else None


def _optional_boolean(data: dict, key: str) -> bool | None:
    if key not in data:
        return None
    value = data[key]
    if not isinstance(value, bool):
        raise ValueError(f"{key} must be a boolean")
    return value


def _route_id(value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Each route identifier must be a nonempty string")
    return value


_EVIDENCE_SOURCES = ("origin", "reused_copy", "browser_cache")


def _verified_routes(observations: list) -> tuple[set[str], set[str]]:
    """Return the verified routes and those verified by an exchange with the origin."""
    reached, fresh = set(), set()
    for observation in observations:
        if not isinstance(observation, dict):
            raise ValueError("Each observation must be an object")
        route = _route_id(observation.get("route_id"))
        in_scope = _optional_boolean(observation, "in_scope")
        response_verified = _optional_boolean(observation, "response_verified")
        response_status = observation.get("response_status")
        source = observation.get("evidence_source", "origin")
        if type(source) is not str or source not in _EVIDENCE_SOURCES:
            raise ValueError("evidence_source must be origin, reused_copy or browser_cache")
        if "response_status" in observation and (
            type(response_status) is not int or not 100 <= response_status <= 599
        ):
            raise ValueError("response_status must be an integer from 100 to 599")
        if (
            in_scope
            and response_verified
            and response_status is not None
            and 200 <= response_status < 300
            # 203 content was transformed by a proxy; 206 and 226 carry only part of a response.
            and response_status not in (203, 206, 226)
        ):
            reached.add(route)
            if source == "origin":
                fresh.add(route)
    return reached, fresh


def evaluate_coverage(data: dict, *, require_spider_run=False) -> dict:
    """Summarize verified, in-scope responses for the declared route inventory.

    Readiness, authentication, and response evidence come from the caller.
    Missing evidence leaves the crawl incomplete; invalid values are rejected.
    """
    if not isinstance(data, dict):
        raise ValueError("Coverage evidence must be an object")
    expected_routes = data.get("expected_routes", [])
    observations = data.get("observations", [])
    if not isinstance(expected_routes, list) or not isinstance(observations, list):
        raise ValueError("expected_routes and observations must be arrays")

    expected = {_route_id(route) for route in expected_routes}
    verified, fresh = _verified_routes(observations)
    reached = expected.intersection(verified)
    from_copies = len(reached - fresh)
    stop_reason = data.get("stop_reason")
    if "stop_reason" in data and (
        not isinstance(stop_reason, str) or not stop_reason.strip()
    ):
        raise ValueError("stop_reason must be a nonempty string")

    authentication_required = _optional_boolean(data, "authentication_required")
    authenticated = _optional_boolean(data, "authenticated")
    reasons = []
    if not expected:
        reasons.append("no_expected_routes")
    browser = _optional_boolean(data, "browser_ready")
    extension = _optional_boolean(data, "extension_ready")
    provider = observed_spider_provider(data) if require_spider_run else None
    if require_spider_run and provider is None:
        reasons.append("spider_start_unverified")
    if provider != "spider" and not browser:
        reasons.append("browser_not_ready")
    if provider in (None, "client") and not extension:
        reasons.append("extension_not_ready")
    if authentication_required is None:
        reasons.append("authentication_requirement_unknown")
    elif authentication_required and not authenticated:
        reasons.append("authentication_unverified")
    if stop_reason != "exhausted":
        reasons.append(_STOP_REASONS.get(stop_reason, "crawl_not_exhausted"))
    if reached != expected:
        reasons.append("routes_not_reached")

    result = {
        "status": "incomplete" if reasons else "complete",
        "reasons": reasons,
        "expected": len(expected),
        "reached": len(reached),
    }
    if from_copies:
        # Routes whose only verifying exchange repeated a stored response.
        result["reached_from_copies"] = from_copies
    return result
