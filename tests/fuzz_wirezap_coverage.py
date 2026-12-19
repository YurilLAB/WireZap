"""Fuzz the coverage evaluation of assessment records against the documented rules.

Each input builds a coverage object with a route inventory, observations of mixed validity and the
readiness, login, stop reason and spider run fields, and checks the result with the rules in
docs/assessment-evidence.md: a route is reached by one verified, in-scope 2xx observation (not 203,
206 or 226), copies count as reached but are counted apart, and anything missing leaves coverage
incomplete with every reason in order. The order of observations, repeated routes and unrelated
observations must not change the result, and the input is never changed.
"""

import copy
import sys

import atheris

with atheris.instrument_imports():
    from tools.wirezap.coverage import evaluate_coverage

ROUTES = ["start_page", "login", "cart", "search"]
BAD_ROUTES = [" ", "", None, 3]
STATUSES = [200, 200, 201, 204, 299, 203, 206, 226, 199, 300, 302, 404, 500, 100, 599]
BAD_STATUSES = [99, 600, True, 200.0, "200", None]
SOURCES = ["origin", "reused_copy", "browser_cache"]
BAD_SOURCES = ["cache", "", 1, None]
BAD_BOOLS = [None, 1, 0, "true"]
STOP_REASONS = ["exhausted", "exhausted", "time_limit", "depth_limit", "scope_limit", "error", "cancelled",
                "other"]
BAD_STOP_REASONS = ["", "  ", 1, None]
STOP_CODES = {"time_limit": "time_limit_reached", "depth_limit": "depth_limit_reached",
              "scope_limit": "scope_limit_reached", "error": "crawl_error", "cancelled": "crawl_cancelled"}
JOBS = {"spider": ("spider",), "spiderAjax": ("spiderAjax", "client"), "spiderClient": ("client",)}
PROVIDERS = ["spider", "spiderAjax", "client"]
BAD_PROVIDERS = ["other", None, 1]


def pick(source, valid, invalid):
    """Mostly a valid value, so that most inputs are evaluated; now and then an invalid one."""
    return source.PickValueInList(invalid) if source.ConsumeIntInRange(0, 15) == 0 \
        else source.PickValueInList(valid)


def is_bool(value):
    return isinstance(value, bool)


def valid_route(value):
    return isinstance(value, str) and value.strip() != ""


def documented(data, require_spider_run):
    """The result the documentation describes, or None where the input must be rejected."""
    if not isinstance(data, dict):
        return None
    expected_routes = data.get("expected_routes", [])
    observations = data.get("observations", [])
    if not isinstance(expected_routes, list) or not isinstance(observations, list):
        return None
    if not all(valid_route(r) for r in expected_routes):
        return None
    verified, fresh = set(), set()
    for o in observations:
        if not isinstance(o, dict) or not valid_route(o.get("route_id")):
            return None
        for key in ("in_scope", "response_verified"):
            if key in o and not is_bool(o[key]):
                return None
        source = o.get("evidence_source", "origin")
        if type(source) is not str or source not in ("origin", "reused_copy", "browser_cache"):
            return None
        status = o.get("response_status")
        if "response_status" in o and (type(status) is not int or not 100 <= status <= 599):
            return None
        if o.get("in_scope") is True and o.get("response_verified") is True and status is not None \
                and 200 <= status < 300 and status not in (203, 206, 226):
            verified.add(o["route_id"])
            if source == "origin":
                fresh.add(o["route_id"])
    if "stop_reason" in data and not valid_route(data["stop_reason"]):
        return None
    for key in ("authentication_required", "authenticated", "browser_ready", "extension_ready"):
        if key in data and not is_bool(data[key]):
            return None
    provider = None
    if require_spider_run:
        run = data.get("spider_run", {})
        if not isinstance(run, dict) or set(run) - {"job", "started_by"}:
            return None
        if "job" in run and (not isinstance(run["job"], str) or run["job"] not in JOBS):
            return None
        if "started_by" in run and run["started_by"] not in ("spider", "spiderAjax", "client"):
            return None
        provider = run.get("started_by") if run.get("started_by") in JOBS.get(run.get("job"), ()) else None

    expected = set(expected_routes)
    reached = expected & verified
    reasons = []
    if not expected:
        reasons.append("no_expected_routes")
    if require_spider_run and provider is None:
        reasons.append("spider_start_unverified")
    if provider != "spider" and data.get("browser_ready") is not True:
        reasons.append("browser_not_ready")
    if provider in (None, "client") and data.get("extension_ready") is not True:
        reasons.append("extension_not_ready")
    if "authentication_required" not in data:
        reasons.append("authentication_requirement_unknown")
    elif data["authentication_required"] and data.get("authenticated") is not True:
        reasons.append("authentication_unverified")
    stop = data.get("stop_reason")
    if stop != "exhausted":
        reasons.append(STOP_CODES.get(stop, "crawl_not_exhausted"))
    if reached != expected:
        reasons.append("routes_not_reached")
    result = {"status": "incomplete" if reasons else "complete", "reasons": reasons,
              "expected": len(expected), "reached": len(reached)}
    if reached - fresh:
        result["reached_from_copies"] = len(reached - fresh)
    return result


def observation(source, routes):
    o = {"route_id": pick(source, routes, BAD_ROUTES)}
    for key in ("in_scope", "response_verified"):
        if source.ConsumeIntInRange(0, 5):
            o[key] = pick(source, [True, True, False], BAD_BOOLS)
    if source.ConsumeIntInRange(0, 5):
        o["response_status"] = pick(source, STATUSES, BAD_STATUSES)
    if source.ConsumeBool():
        o["evidence_source"] = pick(source, SOURCES, BAD_SOURCES)
    return o


def complete_record(source, require):
    """Complete coverage, then a few things broken, so that complete runs and the edges are common."""
    routes = sorted({source.PickValueInList(ROUTES) for _ in range(source.ConsumeIntInRange(1, 4))})
    data = {"expected_routes": routes,
            "observations": [{"route_id": r, "in_scope": True, "response_verified": True,
                              "response_status": source.PickValueInList([200, 201, 204, 299]),
                              "evidence_source": source.PickValueInList(SOURCES)} for r in routes],
            "authentication_required": source.ConsumeBool(), "authenticated": True,
            "browser_ready": True, "extension_ready": True, "stop_reason": "exhausted"}
    if require:
        job = source.PickValueInList(list(JOBS))
        data["spider_run"] = {"job": job, "started_by": source.PickValueInList(list(JOBS[job]))}
    for _ in range(source.ConsumeIntInRange(0, 2)):
        change = source.ConsumeIntInRange(0, 4)
        if change == 0:
            data.pop(source.PickValueInList(sorted(data)), None)
        elif change == 1:
            data.setdefault("observations", []).append(observation(source, routes))
        elif change == 2 and data.get("observations"):
            o = source.PickValueInList(data["observations"])
            key = source.PickValueInList(["in_scope", "response_verified", "response_status", "evidence_source"])
            o[key] = {"response_status": pick(source, STATUSES, BAD_STATUSES),
                      "evidence_source": pick(source, SOURCES, BAD_SOURCES)}.get(
                          key, pick(source, [True, False], BAD_BOOLS))
        elif change == 3:
            key = source.PickValueInList(["authentication_required", "authenticated", "browser_ready",
                                          "extension_ready"])
            data[key] = pick(source, [True, False], BAD_BOOLS)
        else:
            data["stop_reason"] = pick(source, STOP_REASONS, BAD_STOP_REASONS)
    return data


def record(source, require):
    if source.ConsumeIntInRange(0, 2) == 0:
        return complete_record(source, require)
    routes = [source.PickValueInList(ROUTES) for _ in range(source.ConsumeIntInRange(0, 4))]
    data = {}
    if source.ConsumeIntInRange(0, 15):
        data["expected_routes"] = [pick(source, ROUTES, BAD_ROUTES) for _ in routes] if routes else []
    elif source.ConsumeBool():
        data["expected_routes"] = source.PickValueInList(["start_page", {}, None])
    observations = [observation(source, routes or ROUTES) for _ in range(source.ConsumeIntInRange(0, 6))]
    if source.ConsumeIntInRange(0, 15) == 0:
        observations.append(source.PickValueInList([None, "obs", 1, []]))
    if source.ConsumeIntInRange(0, 15):
        data["observations"] = observations
    elif source.ConsumeBool():
        data["observations"] = source.PickValueInList([{}, "o", None])
    for key in ("authentication_required", "authenticated", "browser_ready", "extension_ready"):
        if source.ConsumeIntInRange(0, 3):
            data[key] = pick(source, [True, False], BAD_BOOLS)
    if source.ConsumeIntInRange(0, 3):
        data["stop_reason"] = pick(source, STOP_REASONS, BAD_STOP_REASONS)
    if source.ConsumeBool():
        run = {}
        if source.ConsumeIntInRange(0, 3):
            run["job"] = pick(source, list(JOBS), ["other", 1])
        if source.ConsumeIntInRange(0, 3):
            run["started_by"] = pick(source, PROVIDERS, BAD_PROVIDERS)
        if source.ConsumeIntInRange(0, 15) == 0:
            run["extra"] = True
        data["spider_run"] = run if source.ConsumeIntInRange(0, 15) else source.PickValueInList([None, []])
    return data


def evaluate(data, require):
    try:
        return evaluate_coverage(data, require_spider_run=require)
    except ValueError:
        return None


def fuzz_coverage(data):
    source = atheris.FuzzedDataProvider(data)
    require = source.ConsumeBool()
    coverage = record(source, require)
    original = copy.deepcopy(coverage)
    result = evaluate(coverage, require)
    assert coverage == original, "the evaluation changed its input"
    expected = documented(coverage, require)
    assert result == expected, (coverage, require, result, expected)
    if result is None:
        return
    # Neither the order of observations nor a repeated route changes anything, and nor does an
    # observation that verifies nothing.
    variant = copy.deepcopy(coverage)
    if isinstance(variant.get("observations"), list):
        variant["observations"].reverse()
        variant["observations"].append({"route_id": "unrelated", "in_scope": False})
    if variant.get("expected_routes"):
        variant["expected_routes"] = variant["expected_routes"] + variant["expected_routes"][:1]
    assert evaluate(variant, require) == result, (coverage, variant)
    # A route reached only through a copy still counts as reached.
    assert result["reached"] <= result["expected"]
    assert result.get("reached_from_copies", 0) <= result["reached"]
    assert (result["status"] == "complete") == (result["reasons"] == [])


if __name__ == "__main__":
    atheris.Setup(sys.argv, fuzz_coverage, enable_python_coverage=True)
    atheris.Fuzz()
