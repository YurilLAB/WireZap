"""Optional Atheris check of browser coverage and evidence-stream integrity."""

import hashlib
import json
import sys

if not __debug__:
    raise SystemExit("Browser map fuzzing requires Python assertions. Run without -O or PYTHONOPTIMIZE.")

import atheris

with atheris.instrument_imports():
    from tools.wirezap.browser_map import evaluate_browser_map


def fuzz(data):
    source = atheris.FuzzedDataProvider(data)
    expected = [{"location_id": f"private-loc-{i}", "condition_id": "private-heading"} for i in range(3)]
    inventory = json.dumps({
        "schema_version": 1, "run_id": "private-run", "context_id": "private-context",
        "role_id": "private-role", "tab_id": "private-tab", "states": expected,
    }).encode()
    seen, referenced, responded, navigated = set(), set(), set(), set()
    visits = [0] * len(expected)
    first_visible = [None] * len(expected)
    events = []

    def event(kind, **fields):
        events.append({"seq": len(events) + 1, "tab_id": "private-tab", "kind": kind, **fields})

    mutation = source.ConsumeIntInRange(0, 6)
    for index in range(source.ConsumeIntInRange(1, 8)):
        slot = source.ConsumeIntInRange(0, 2)
        place = expected[slot]["location_id"]
        role_ok, scope, target_tab, current = (source.ConsumeBool() for _ in range(4))
        document, element, viewport, identity = (source.ConsumeBool() for _ in range(4))
        referred, received = source.ConsumeBool(), source.ConsumeBool()
        nav = f"private-nav-{index}"
        event("identity", role_id="private-role", verified=role_ok)
        if referred:
            event("reference", in_scope=scope, location_id=place)
        if received:
            event("response", in_scope=scope, location_id=place,
                  status=source.ConsumeIntInRange(100, 599))
        event("navigation", in_scope=scope, location_id=place, navigation_id=nav)
        event("visible", navigation_id=nav if current else "stale", location_id=place,
              condition_id="private-heading", document_visible=document, element_visible=element,
              in_viewport=viewport, identity_verified=identity, role_id="private-role",
              tab_id="private-tab" if target_tab else "other-tab")
        if role_ok and scope:
            navigated.add(slot)
            visits[slot] += 1
            if referred:
                referenced.add(slot)
            if received:
                responded.add(slot)
            if all((target_tab, current, document, element, viewport, identity)):
                if slot not in seen:
                    first_visible[slot] = visits[slot]
                seen.add(slot)
    # Always include a valid revisit when requested, so the oracle exercises first
    # witnesses on later visits without relying on several rare booleans coinciding.
    if source.ConsumeBool():
        slot = source.ConsumeIntInRange(0, len(expected) - 1)
        place = expected[slot]["location_id"]
        event("identity", role_id="private-role", verified=True)
        for nav in ("revisit-start", "revisit-return"):
            event("navigation", in_scope=True, location_id=place, navigation_id=nav)
        event("visible", navigation_id="revisit-return", location_id=place,
              condition_id="private-heading", document_visible=True, element_visible=True,
              in_viewport=True, identity_verified=True, role_id="private-role")
        navigated.add(slot)
        visits[slot] += 2
        if slot not in seen:
            first_visible[slot] = visits[slot]
        seen.add(slot)
    event("identity", role_id="private-role", verified=True)
    final_identity = True
    if source.ConsumeBool():
        scope, same_tab, same_nav, same_place, same_role, verified = (source.ConsumeBool() for _ in range(6))
        event("navigation", in_scope=scope, location_id="unlisted", navigation_id="redirect")
        event("visible", tab_id="private-tab" if same_tab else "other-tab",
              navigation_id="redirect" if same_nav else "previous",
              location_id="unlisted" if same_place else "elsewhere", condition_id="private-heading",
              document_visible=True, element_visible=True, in_viewport=True,
              role_id="private-role" if same_role else "guest", identity_verified=verified)
        if scope and same_tab and same_nav and same_place:
            final_identity = same_role and verified
    raw_count = len(events)
    digest = hashlib.sha256(inventory).hexdigest()
    if mutation == 1:
        events.extend(events[::-1])
    elif mutation == 2:
        events.pop()
    elif mutation == 3:
        events.append({**events[-1], "tab_id": "conflicting-replay"})
    elif mutation == 4:
        digest = "0" * 64
    elif mutation == 5:
        events[0], events[1] = events[1], events[0]
    elif mutation == 6:
        events[-1]["seq"] = True
    stop = "exhausted" if source.ConsumeBool() else "cancelled"
    capture = {
        "schema_version": 1, "inventory_sha256": digest, "run_id": "private-run", "context_id": "private-context",
        "stop_reason": stop, "event_count": raw_count, "events": events,
    }
    try:
        report, diagnostics = evaluate_browser_map(inventory, json.dumps(capture).encode(), include_diagnostics=True)
    except ValueError:
        assert mutation >= 2
        return
    assert mutation in (0, 1)
    assert len(diagnostics["states"]) == len(expected)
    for i, row in enumerate(diagnostics["states"]):
        assert row["location_id"] == expected[i]["location_id"]
        assert row["condition_id"] == expected[i]["condition_id"]
        assert row["referenced"] == (i in referenced)
        assert row["with_http_response"] == (i in responded)
        assert row["navigated"] == (i in navigated)
        assert row["location_visits"] == visits[i]
        assert row["first_visible_on_visit"] == first_visible[i]
        assert row["visible"] == (i in seen)
        if row["visible"]:
            assert not row["visibility_gaps"]
    assert report["states"] == {"expected": 3, "visible": len(seen), "unverified": 3-len(seen)}
    assert report["locations"] == {
        "expected": 3, "referenced": len(referenced), "with_http_response": len(responded),
        "navigated": len(navigated),
    }
    assert ("final_identity_unverified" in report["reasons"]) == (not final_identity)
    assert (report["status"] == "complete") == (len(seen) == 3 and stop == "exhausted" and final_identity)
    assert "private-" not in json.dumps(report)


if __name__ == "__main__":
    atheris.Setup(sys.argv, fuzz, enable_python_coverage=True)
    atheris.Fuzz()
