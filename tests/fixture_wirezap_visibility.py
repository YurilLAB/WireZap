"""Read paint and viewport evidence from a settled element in the browser fixtures."""


def observe_visibility(locator):
    return locator.evaluate("""element => new Promise((resolve, reject) => {
        if (typeof element.checkVisibility !== 'function') {
            throw new Error('The fixture browser must support checkVisibility');
        }
        const observer = new IntersectionObserver(([entry]) => {
            clearTimeout(timeout);
            observer.disconnect();
            const rect = entry.intersectionRect;
            resolve({
                document_visible: element.ownerDocument.visibilityState === 'visible',
                element_visible: element.checkVisibility({
                    opacityProperty: true, visibilityProperty: true, contentVisibilityAuto: true
                }),
                in_viewport: entry.isIntersecting && rect.width > 0 && rect.height > 0
            });
        });
        const timeout = setTimeout(() => {
            observer.disconnect();
            reject(new Error('No viewport observation for the fixture element'));
        }, 3000);
        observer.observe(element);
    })""")


def check_clipping(browser):
    """Compare the recorded map with fixed CSS controls in a single document."""
    import hashlib
    import json

    from tools.wirezap.browser_map import summarize

    cases = (
        ("whole", "", "", True),
        ("transparent-parent", "opacity:0", "", False),
        ("transparent-element", "", "opacity:0", False),
        ("clipped", "", "margin-top:50px", False),
        ("edge", "", "margin-top:35px", False),
        ("one-pixel", "", "margin-top:34px", True),
        ("scrollable-clipped", "overflow:auto", "margin-top:50px", False),
        ("offscreen", "position:absolute;left:-500px", "", False),
        ("hidden", "", "visibility:hidden", False),
    )
    inventory = json.dumps({
        "schema_version": 1, "run_id": "css", "context_id": "fresh", "role_id": "public",
        "tab_id": "one", "states": [{"location_id": "shell", "condition_id": name}
                                    for name, *_ in cases],
    }).encode()
    events = [{"kind": "identity", "role_id": "public", "verified": True},
              {"kind": "navigation", "navigation_id": "doc", "location_id": "shell", "in_scope": True}]
    with browser.new_context() as context:
        page = context.new_page()
        page.set_content("""<style>section {overflow:hidden;width:200px;height:35px}
            h1 {margin:0;font:20px/24px sans-serif;background:magenta}</style>
            <section><h1>Details</h1></section>""")
        for name, ancestor_css, heading_css, expected in cases:
            page.locator("section").evaluate("(e, css) => e.style.cssText = css", ancestor_css)
            heading = page.locator("h1")
            heading.evaluate("(e, css) => e.style.cssText = css", heading_css)
            observation = observe_visibility(heading)
            assert all(observation.values()) == expected, (name, observation)
            events.append({"kind": "visible", "navigation_id": "doc", "location_id": "shell",
                           "condition_id": name, "role_id": "public", "identity_verified": True,
                           **observation})
    capture = {"schema_version": 1, "run_id": "css", "context_id": "fresh",
               "inventory_sha256": hashlib.sha256(inventory).hexdigest(),
               "event_count": len(events), "stop_reason": "exhausted",
               "events": [dict(e, seq=i, tab_id="one") for i, e in enumerate(events, 1)]}
    report = summarize(inventory, json.dumps(capture).encode())
    assert report["states"] == {"expected": 9, "visible": 2, "unverified": 7}
    print("CSS visibility fixture: 2/2 positive and 7/7 negative controls agreed with the map.")
