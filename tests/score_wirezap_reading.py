"""Score independent and shared reading lists against successful origin requests."""

from fixture_wirezap_reading import LEAF_IDS


ORDER = ("spider", "spiderAjax", "spiderClient")
LANES = ("baseline", "handoff")
LEAVES = LEAF_IDS


def _leaf_set(value):
    if not isinstance(value, (set, frozenset, list, tuple)) or any(
        not isinstance(leaf, str) or leaf not in LEAVES for leaf in value
    ):
        raise ValueError("Expected a collection of fixture leaf IDs")
    return set(value)


def _score_lane(lane, runs):
    engines = {}
    prior_verified = set()
    all_inherited = set()
    total_requests = 0
    within_engine_duplicates = 0
    completed_runs = 0
    for index, engine in enumerate(ORDER):
        key = (lane, engine)
        attempt = runs.get(key, {})
        if not isinstance(attempt, dict):
            raise ValueError("Invalid reading fixture run")
        status = attempt.get("status") if key in runs else "missing"
        if key in runs and status not in ("complete", "incomplete"):
            raise ValueError("Invalid reading fixture run status")
        inherited = None
        if "inherited" in attempt or status == "complete":
            inherited = _leaf_set(attempt.get("inherited"))
            expected = prior_verified if lane == "handoff" else set()
            if inherited != expected:
                raise ValueError("Reading list differs from the earlier verified handoff")
            all_inherited.update(inherited)
        row = {"status": status, "completed": status == "complete",
               "inherited": sorted(inherited) if inherited is not None else None}
        engines[engine] = row
        if status != "complete":
            continue

        verified = _leaf_set(attempt.get("verified"))
        counts = attempt.get("successful_gets")
        if not isinstance(counts, dict) or any(
            leaf not in LEAVES or type(count) is not int or count < 0 for leaf, count in counts.items()
        ):
            raise ValueError("Invalid successful fixture GET counts")
        requested = {leaf for leaf, count in counts.items() if count > 0}
        if verified != requested:
            raise ValueError("Verified leaves must match positive successful GET counts")
        requests = sum(counts.values())
        duplicates = requests - len(requested)
        # After a missing predecessor the local counts remain valid. The earlier
        # traffic and verified leaves for a whole-lane marginal count are unknown.
        prefix_complete = completed_runs == index
        row.update(
            verified=sorted(verified), successful_leaf_gets=requests,
            within_engine_duplicate_leaf_gets=duplicates,
            duplicate_leaf_gets=requests - len(verified - prior_verified) if prefix_complete else None,
            newly_contributed=sorted(verified - prior_verified) if prefix_complete else None,
        )
        prior_verified.update(verified)
        total_requests += requests
        within_engine_duplicates += duplicates
        completed_runs += 1

    complete = completed_runs == len(ORDER)
    lane_result = {"status": "complete" if complete else "incomplete", "completed": complete,
                   "planned_runs": len(ORDER), "completed_runs": completed_runs, "engines": engines}
    if complete:
        duplicates = total_requests - len(prior_verified)
        lane_result.update(
            inherited=sorted(all_inherited), verified=sorted(prior_verified),
            newly_contributed=sorted(prior_verified), successful_leaf_gets=total_requests,
            duplicate_leaf_gets=duplicates,
            within_engine_duplicate_leaf_gets=within_engine_duplicates,
            cross_engine_revisits=duplicates - within_engine_duplicates,
        )
    return lane_result


def score_reading(runs):
    """Compare only two complete lanes with the entire declared inventory verified."""
    planned = {(lane, engine) for lane in LANES for engine in ORDER}
    if not isinstance(runs, dict) or runs.keys() - planned:
        raise ValueError("Unknown reading fixture run")
    lanes = {lane: _score_lane(lane, runs) for lane in LANES}
    completed = sum(result["completed_runs"] for result in lanes.values())
    if completed < len(planned):
        comparison = {"status": "incomplete", "reason": "missing_run_evidence"}
    elif any(set(result["verified"]) != LEAVES for result in lanes.values()):
        comparison = {"status": "incomplete", "reason": "coverage_shortfall"}
    else:
        comparison = {"status": "complete", "equal_verified_routes": True}
        for metric in ("successful_leaf_gets", "cross_engine_revisits"):
            comparison[metric + "_saved"] = lanes["baseline"][metric] - lanes["handoff"][metric]
    return {"status": "complete" if completed == len(planned) else "incomplete",
            "planned_runs": len(planned), "completed_runs": completed, "lanes": lanes,
            "comparison": comparison}
