"""Read paint and viewport evidence from a settled element in the browser fixtures."""


def _observe_geometry(locator):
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


def observe_visibility(page, selector):
    """Observe the known fixture target and measure its contribution to the viewport."""
    import base64

    flags = _observe_geometry(page.locator(selector))
    # Page screenshots preserve the scroll position. Hide only the target's
    # paint for the reference image, leaving its layout space intact.
    options = {"scale": "css", "animations": "disabled", "timeout": 3000}
    hide_target = selector + " {opacity: 0 !important}"
    frames = [page.screenshot(**options), page.screenshot(style=hide_target, **options),
              page.screenshot(style=hide_target, **options), page.screenshot(**options)]
    # Compare decoded pixels so image metadata and PNG compression cannot
    # masquerade as a visible difference. Only the synthetic fixture is captured.
    pixels = page.evaluate("""async frames => {
        const images = await Promise.all(frames.map(async frame => {
            const image = new Image();
            image.src = 'data:image/png;base64,' + frame;
            await image.decode();
            return image;
        }));
        const {width, height} = images[0];
        if (images.some(image => image.width !== width || image.height !== height)) {
            throw new Error('Fixture viewport changed during the paint reference');
        }
        const ctx = new OffscreenCanvas(width, height).getContext('2d');
        ctx.globalCompositeOperation = 'copy';
        const [before, hidden, hiddenAgain, restored] = images.map(image => {
            ctx.drawImage(image, 0, 0);
            return new Uint32Array(ctx.getImageData(0, 0, width, height).data.buffer);
        });
        let changed = 0;
        for (let i = 0; i < before.length; i++) {
            if (before[i] !== restored[i]) {
                throw new Error('Fixture pixels changed after restoring the target');
            }
            if (hidden[i] !== hiddenAgain[i]) {
                throw new Error('Fixture pixels changed in the hidden reference');
            }
            if (before[i] !== hidden[i]) changed++;
        }
        return changed;
    }""", [base64.b64encode(frame).decode("ascii") for frame in frames])
    if all(flags.values()) and pixels == 0:
        flags["element_visible"] = False
    return flags, pixels


def check_clipping(browser):
    """Check each state against the known number of painted target pixels."""
    import hashlib
    import json

    from tools.wirezap.browser_map import evaluate_browser_map

    if not __debug__:
        raise RuntimeError("Run the clipping fixture with Python assertions enabled.")
    cases = (
        ("whole", "", "", "", 4800),
        ("transparent-parent", "opacity:0", "", "", 0),
        ("transparent-element", "", "opacity:0", "", 0),
        ("clipped", "", "margin-top:50px", "", 0),
        ("edge", "", "margin-top:35px", "", 0),
        ("one-pixel", "", "margin-top:34px", "", 200),
        ("scrollable-clipped", "overflow:auto", "margin-top:50px", "", 0),
        ("offscreen", "position:absolute;left:-500px", "", "", 0),
        ("hidden", "", "visibility:hidden", "", 0),
        ("opaque-cover", "", "", "display:block", 0),
        ("partial-cover", "", "", "display:block;top:1px", 200),
        ("transparent-cover", "", "", "display:block;opacity:0", 4800),
        ("transparent-filter", "", "filter:opacity(0)", "", 0),
        ("empty-clip-path", "", "clip-path:circle(0)", "", 0),
    )
    inventory = json.dumps({
        "schema_version": 1, "run_id": "css", "context_id": "fresh", "role_id": "public",
        "tab_id": "one", "states": [{"location_id": "shell", "condition_id": name}
                                    for name, *_ in cases],
    }).encode()
    events = [{"kind": "identity", "role_id": "public", "verified": True},
              {"kind": "navigation", "navigation_id": "doc", "location_id": "shell", "in_scope": True}]
    with browser.new_context(viewport={"width": 256, "height": 80}, device_scale_factor=1) as context:
        page = context.new_page()
        page.set_content("""<!doctype html><style>
            body {margin:0} section {position:relative;overflow:hidden;width:200px;height:35px}
            h1 {margin:0;font:20px/24px sans-serif;background:magenta}
            #cover {display:none;position:absolute;inset:0;background:white;pointer-events:none}
            #decoy {position:absolute;left:210px;top:4px;width:12px;height:12px;background:magenta}
            </style><section><h1>Details</h1><div id="cover"></div></section><div id="decoy"></div>""")
        for name, ancestor_css, heading_css, cover_css, expected_pixels in cases:
            for selector, css in (("section", ancestor_css), ("h1", heading_css), ("#cover", cover_css)):
                page.locator(selector).evaluate("(e, css) => e.style.cssText = css", css)
            observation, pixels = observe_visibility(page, "h1")
            assert pixels == expected_pixels, (name, pixels, expected_pixels)
            assert all(observation.values()) == (expected_pixels > 0), (name, observation)
            events.append({"kind": "visible", "navigation_id": "doc", "location_id": "shell",
                           "condition_id": name, "role_id": "public", "identity_verified": True,
                           **observation})
    capture = {"schema_version": 1, "run_id": "css", "context_id": "fresh",
               "inventory_sha256": hashlib.sha256(inventory).hexdigest(),
               "event_count": len(events), "stop_reason": "exhausted",
               "events": [dict(e, seq=i, tab_id="one") for i, e in enumerate(events, 1)]}
    report, diagnostics = evaluate_browser_map(inventory, json.dumps(capture).encode(), include_diagnostics=True)
    assert [(row["condition_id"], row["visible"]) for row in diagnostics["states"]] == [
        (name, pixels > 0) for name, _, _, _, pixels in cases
    ]
    assert report["states"] == {"expected": 14, "visible": 4, "unverified": 10}
    print("CSS paint fixture: exact pixel counts and condition IDs matched 4 positive and 10 negative controls.")
