"""Fuzz repeated requests and evidence changes using exchanges captured from the local museum."""

from copy import deepcopy
import sys

if not __debug__:
    raise SystemExit("Museum fuzzing requires Python assertions.")

import atheris

with atheris.instrument_imports():
    from benchmark_wirezap_museum_session import grade_final, verify_checkpoint
    from evidence_wirezap_site_pair import EvidenceError
    from fixture_wirezap_museum import museum_site
    from test_wirezap_site_pair_evidence import DOC, exchange


ORIGINS = ("museum", "collection")


def recorded(site, origin, path, headers=None):
    entry = exchange(site._servers[origin], path, headers=headers)
    return entry, (origin, site._servers[origin].arrivals()[-1])


def fuzz_session(site, before_pool, after_pool, data):
    source = atheris.FuzzedDataProvider(data)
    before = [before_pool[0], *(item for item in before_pool[1:] if source.ConsumeBool())]
    after = [after_pool[0], *(item for item in after_pool[1:] if source.ConsumeBool())]
    first_arrivals = [arrival for _, arrival in before]
    arrivals = [*first_arrivals, *(arrival for _, arrival in after)]
    checkpoint = verify_checkpoint([entry for entry, _ in before], site, first_arrivals, ORIGINS, False)
    retained = [entry for entry, _ in before if source.ConsumeBool()]
    fresh = [entry for entry, _ in after]
    mutation = source.ConsumeIntInRange(0, 5)
    slot = source.ConsumeIntInRange(0, len(fresh) - 1)
    if mutation == 1:
        fresh.pop(slot)
    elif mutation == 2:
        fresh.append(fresh[slot])
    elif mutation == 3:
        row = deepcopy(fresh[slot])
        row["request"]["headers"].append({"name": "Purpose", "value": source.ConsumeBytes(16).hex()})
        fresh[slot] = row
    elif mutation == 4:
        fresh[slot] = {"response": None}
    elif mutation == 5:
        row = deepcopy(fresh[slot])
        row["request"]["url"] += "?different"
        fresh[slot] = row
    final = [*retained, *fresh]
    if source.ConsumeBool():
        final.reverse()

    try:
        result = grade_final(checkpoint, final, site, arrivals, ORIGINS, False)
    except EvidenceError:
        assert mutation, "A complete matching capture failed verification"
        return
    assert not mutation, "Changed, missing or replayed evidence received credit"

    # Pool entries are captured in a fixed order. The first stage always has the
    # museum entrance, sometimes /visit and sometimes a collection document.
    first_urls = {entry["request"]["url"] for entry, _ in before}
    second_urls = [entry["request"]["url"] for entry, _ in after]
    labels = {site.base + "/": "home", site.base + "/visit": "visit", site.collection_base + "/": "collections"}
    first_docs = {"collections"} if before_pool[2] in before else set()
    second_docs = {"home"}
    if after_pool[2] in after:
        second_docs.add("visit")
    if after_pool[4] in after:
        second_docs.add("collections")
    assert result["client_stage_gets_to_previously_reached_pages"] == sum(url in first_urls for url in second_urls)
    assert result["second_stage"]["repeat_page_gets"] == len(second_urls) - len(set(second_urls))
    assert result["new_in_client_stage"] == sorted(labels[url] for url in set(second_urls) - first_urls)
    assert result["first_document_on_previously_fetched_pages"] == sorted(
        (second_docs - first_docs) & {labels[url] for url in first_urls}
    )


def main():
    # Capture actual HTTP receipts once. Fuzzing then operates entirely in memory.
    with museum_site() as site:
        before = [recorded(site, "museum", "/"), recorded(site, "museum", "/visit"),
                  recorded(site, "collection", "/", DOC)]
        after = [recorded(site, "museum", "/", DOC), recorded(site, "museum", "/", DOC),
                 recorded(site, "museum", "/visit", DOC),
                 recorded(site, "museum", "/visit", {"Sec-Fetch-Dest": "track"}),
                 recorded(site, "collection", "/", DOC)]
    atheris.Setup(sys.argv, lambda data: fuzz_session(site, before, after, data))
    atheris.Fuzz()


if __name__ == "__main__":
    main()
