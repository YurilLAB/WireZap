"""Score corroborated observations from independent runs on the two fixed sites."""

from fixture_wirezap_site_pair import DOCUMENT_ROUTES, FINDING_ROUTES, HELD_OUT, PROTECTED, ROUTES


ENGINES = ("spider", "spiderClient", "spiderAjax")
VARIANTS = ("good", "bad")
EVIDENCE = ("http", "documents", "blocked", "control_arrivals", "findings")
ROUTE_IDS = frozenset(ROUTES.values())
HTTP_INVENTORY = ROUTE_IDS - HELD_OUT


def _observations(run, engine):
    values = {}
    for key in EVIDENCE:
        group = run.get(key)
        if not isinstance(group, (set, frozenset, list, tuple)):
            raise ValueError("A completed fixture run requires every evidence collection")
        try:
            values[key] = set(group)
        except TypeError:
            raise ValueError("Invalid fixture observation") from None
    if not values["http"] <= ROUTE_IDS or not values["documents"] <= values["http"]:
        raise ValueError("Each document requires a verified fixture exchange")
    if engine == "spider" and values["documents"]:
        raise ValueError("Traditional Spider cannot verify a browser document")
    if not values["blocked"] <= PROTECTED or not values["control_arrivals"] <= HELD_OUT:
        raise ValueError("Unexpected fixture control")
    if not (values["http"] & HELD_OUT) <= values["control_arrivals"]:
        raise ValueError("A verified held-out exchange requires a control arrival")
    for finding in values["findings"]:
        if (not isinstance(finding, tuple) or len(finding) != 2
                or finding[0] not in FINDING_ROUTES or finding[1] not in values["http"]):
            raise ValueError("A reported finding requires a known rule and verified route")
    values["findings"] = {finding for finding in values["findings"] if finding[1] in HTTP_INVENTORY}
    return values


def _coverage(observed, inventory):
    result = {}
    for group, expected in (("public", inventory - PROTECTED), ("protected", inventory & PROTECTED)):
        reached = observed & expected
        result[group] = {"reached": len(reached), "expected": len(expected),
                         "routes": sorted(reached), "missed": sorted(expected - reached)}
    return result


def _locations(pairs):
    return [{"rule": rule, "route": route} for rule, route in sorted(pairs)]


def _grade(values, variant, browser):
    truth = set(FINDING_ROUTES.items()) if variant == "bad" else set()
    detected = values["findings"]
    matched = detected & truth
    return {
        "status": "complete",
        "http": _coverage(values["http"], HTTP_INVENTORY),
        "documents": _coverage(values["documents"], DOCUMENT_ROUTES) if browser else None,
        "blocked": sorted(values["blocked"]),
        "control_arrivals": sorted(values["control_arrivals"]),
        "findings": {"tp": len(matched), "fp": len(detected - truth), "fn": len(truth - detected),
                     "precision": len(matched) / len(detected) if detected else None,
                     "recall": len(matched) / len(truth) if truth else None,
                     "matched": _locations(matched), "unexpected": _locations(detected - truth),
                     "missed": _locations(truth - detected)},
    }


def _team(completed, engines, variant):
    if len(completed) < len(engines):
        return {"status": "incomplete", "unavailable_engines": [e for e in engines if e not in completed]}
    union = {key: set().union(*(values[key] for values in completed.values())) for key in EVIDENCE}
    result = _grade(union, variant, any(engine != "spider" for engine in engines))
    result["exclusive"] = {}
    for engine, own in completed.items():
        others = [values for name, values in completed.items() if name != engine]
        other_http = set().union(*(values["http"] for values in others))
        other_findings = set().union(*(values["findings"] for values in others))
        result["exclusive"][engine] = {"http": sorted((own["http"] - other_http) & HTTP_INVENTORY),
                                       "findings": _locations(own["findings"] - other_findings)}
    return result


def score_site_pair(engines, runs):
    """Return JSON-ready scores. Only a complete, matched capture can enter a comparison."""
    engines = tuple(engines)
    if not engines or len(set(engines)) != len(engines) or any(e not in ENGINES for e in engines):
        raise ValueError("Select distinct fixture spider providers")
    planned = {(variant, engine) for variant in VARIANTS for engine in engines}
    if runs.keys() - planned:
        raise ValueError("Unexpected fixture run")
    variants, observations = {}, {}
    for variant in VARIANTS:
        rows, complete = {}, {}
        for engine in engines:
            key = (variant, engine)
            if key not in runs:
                rows[engine] = {"status": "missing"}
                continue
            status = runs[key].get("status") if isinstance(runs[key], dict) else None
            if status == "incomplete":
                rows[engine] = {"status": "incomplete"}
                continue
            if status != "complete":
                raise ValueError("Unknown fixture run status")
            values = _observations(runs[key], engine)
            complete[engine] = observations[key] = values
            rows[engine] = _grade(values, variant, engine != "spider")
        variants[variant] = {"engines": rows, "team": _team(complete, engines, variant)}

    paired = {}
    for engine in engines:
        good, bad = (observations.get((variant, engine)) for variant in VARIANTS)
        if good is None or bad is None:
            paired[engine] = {"status": "incomplete"}
            continue
        fields = {"status": "complete"}
        for key, inventory in (("http", HTTP_INVENTORY), ("documents", DOCUMENT_ROUTES)):
            if key == "documents" and engine == "spider":
                continue
            fields[key] = {"good_only": sorted((good[key] - bad[key]) & inventory),
                           "bad_only": sorted((bad[key] - good[key]) & inventory)}
        paired[engine] = fields
    return {"status": "complete" if len(observations) == len(planned) else "incomplete",
            "planned_runs": len(planned), "completed_runs": len(observations),
            "variants": variants, "paired": paired}


def acceptance_issues(scores):
    issues = [] if scores["status"] == "complete" else ["missing_run_evidence"]
    for variant, result in scores["variants"].items():
        team = result["team"]
        verified = [row for row in result["engines"].values() if row["status"] == "complete"]
        if any(row["control_arrivals"] for row in verified):
            issues.append(variant + "_unlinked_control_reached")
        if any(row["findings"]["fp"] for row in verified):
            issues.append(variant + "_unexpected_finding")
        if team["status"] != "complete":
            continue
        for metric in ("http", "documents"):
            for group, coverage in team[metric].items():
                if coverage["reached"] != coverage["expected"] or coverage["missed"]:
                    issues.append(f"{variant}_{group}_{metric}_incomplete")
        if variant == "bad" and team["findings"]["tp"] != len(FINDING_ROUTES):
            issues.append("bad_seed_not_detected")
    return issues
