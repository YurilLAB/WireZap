# Browser coverage evidence

A team reviewing a modern application needs to know which screens a particular user actually saw. A request for the application shell can succeed even if a protected screen never finishes rendering. WireZap should report the HTTP response and the visible state separately. This plan covers evaluation of recorded evidence. The browser collector, role-specific results, and the new report fields are pending.

## Table of contents

- [What the tools show](#what-the-tools-show)
- [What WireZap can verify today](#what-wirezap-can-verify-today)
- [Proposed evidence record](#proposed-evidence-record)
- [What the team would see](#what-the-team-would-see)
- [Acceptance fixtures](#acceptance-fixtures)
- [Delivery and validation](#delivery-and-validation)

## What the tools show

The upstream references were checked on 5 December 2026.

ZAP recommends Client Spider for modern applications. It receives browser information through the ZAP extension. Its Client Map distinguishes a reference found in the DOM, a fragment location, a redirect, and a resource loaded as content. Client History also records events such as page loads and DOM mutations. An analyst needs the type of observation to interpret a map entry. [ZAP Client Spider](https://www.zaproxy.org/docs/desktop/addons/client-side-integration/spider/), [ZAP Client Map and History](https://www.zaproxy.org/docs/desktop/addons/client-side-integration/)

ZAP's older AJAX Spider uses Crawljax. An automation plan labeled `spiderAjax` can run Client Spider when the AJAX add-on is absent. The manual and automated Client Map YAML exports also differ. For example, the automated export omits components. WireZap should record the engine that actually ran and which exporter produced an input. The automation help in WireZap's pinned Client 0.35.0 package confirms both differences. [AJAX Spider](https://www.zaproxy.org/docs/desktop/addons/ajax-spider/), [Client Side Integration automation](https://www.zaproxy.org/docs/desktop/addons/client-side-integration/automation/), [fork add-on manifest](../zap/src/main/main-add-ons.yml)

We exercised the context-filtered YAML writer in that package on Java 17. A fixture with two eligible URLs produced four nodes. The export included the root and an out-of-context parent's name to preserve the tree, plus one visited and one unvisited child. Only the unvisited child had a `visited` field. Across 256 combinations of scope and visit flags on four ordinary nodes, the output matched the expected names, URLs, counts, and visit fields. An additional storage node was omitted in all cases. Raw map labels can therefore disclose information outside the intended context, and the node total includes more than visited pages. [Pinned Client Map writer](https://github.com/zaproxy/zap-extensions/blob/client-v0.35.0/addOns/client/src/main/java/org/zaproxy/addon/client/internal/ClientMapWriter.java#L70-L149)

Burp Suite Professional's crawl paths view shows the first path discovered to a location, its actions and associated HTTP messages. It can show a browser screenshot. Its regular project view combines runs, while an isolated scan has its own view. Burp documents that a fragment can change an application's screen without another server request. These are useful distinctions for a WireZap review. An isolated capture identifies which run supplied the evidence, and a browser observation can explain a screen change absent from HTTP history. This is a comparison of documented behavior. We have no head-to-head measurement of coverage or speed. [Burp Professional crawl paths](https://portswigger.net/burp/documentation/desktop/tools/target/crawl-paths), [Burp crawl settings](https://portswigger.net/burp/documentation/scanner/scan-configurations/crawl-settings)

## What WireZap can verify today

Version 1 accepts private assertions about the run and can check exact recorded HAR requests against expected response bodies. The public report contains an expected route count, reached count, and coverage status. It does not have fields for a browser state, a role on each observation, or the capture producer. The existing loopback test verifies ordinary proxy traffic through a packaged daemon. [Evidence guide](assessment-evidence.md), [assessment reader](../tools/wirezap/assessment.py), [coverage evaluator](../tools/wirezap/coverage.py), [live fixture](../tests/live_wirezap_har.py)

Nine offline checks against the published `4d158f4` baseline confirmed these boundaries. Repeated visits counted once. A time limit kept a run incomplete even after its expected route was reached. An empty inventory gave zero expected, zero reached, and incomplete. A matching HAR shell verified its HTTP response, and a fragment in a HAR route rule was rejected. Supplied positive assertions passed. Additional role fields on conflicting observations did not change a verdict or flag a role change between runs. An extra field containing a private sentinel stayed out of the report. Version 1 input must therefore come from someone who can vouch for the run and identity. [HAR evaluator](../tools/wirezap/har.py), [run comparison](../tools/wirezap/comparison.py), [report exporter](../tools/wirezap/report.py)

The current comparison can also flag a change in the run-level role, environment or rule policy when declared in the private inputs. These declarations do not establish the identity of an individual browser observation. [Comparison guide](assessment-evidence.md#compare-two-assessment-runs)

## Proposed evidence record

1. Before a run, the fixture owner declares a versioned inventory of expected HTTP responses and browser states for each role. A browser state names the expected visible condition and whether it requires a fresh response. A screen change served from memory can legitimately require no new response.
2. The trusted recorder starts a fresh profile and capture per role. It records the private run ID, fixture build, inventory digest, actual engine and version, browser version, exporter and format version. It binds each observation to that capture, its browser context, and its navigation. A role assertion expires at logout, a role change, or loss of identity evidence. A second tab cannot satisfy the first tab's state by matching its URL.
3. For an HTTP check, preserve the existing digest-bound HAR verification. For a screen check, require an observer to see the expected visible condition in the intended navigation and role. A candidate link, a background prefetch, and a completed task can each explain progress. None alone supplies a visible state. Keep a private reference connecting the two kinds of evidence when the inventory requires both.
4. Before exporting, close the capture, record why it ended, and verify its digests. Order events within each capture, using recorder-issued sequence numbers. Count repeat deliveries once. Reject an event key reused with conflicting contents. A detected gap makes the affected evidence incomplete. A digest detects changed bytes; the recorder still establishes who collected them and when.

Use a new version for input or output fields that change the meaning of coverage. Keep version 1 records readable with their existing meaning. Readers that only understand version 1 should reject the new version. A comparison must flag changes to role, build, evidence type, or inventory before a team interprets a change in totals.

## What the team would see

For a declared inventory, show each metric with its own denominator. For example, a team might see "HTTP responses verified: 3 of 3. Expected screens observed: 1 of 2. Run incomplete: session expired." With a missing inventory, show "Expected screen coverage unknown" and omit its percentage. A known inventory with a missing observation is incomplete. Run health remains visible in both cases, including cancellation, extension loss, or time limit.

Keep capture files, role names, URLs, fragments, screenshots, DOM text, selectors, cookies, request bodies and full hashes of content private. The shared result needs counts, reviewed reason codes and an opaque assessment reference. Keep separate role summaries private by default when a small team or privileged workflow could be identified by a count. Inspect private evidence locally to resolve a dispute. The existing finding verdict requires its own checks. A visible screen cannot upgrade it. [Finding verification](../tools/wirezap/verification.py)

## Acceptance fixtures

| Recorded fixture | Expected evidence decision |
| --- | --- |
| Two fragment screens use one cached shell. Both become visible, and only the initial request reaches the fixture. | Two declared screens can pass with one HTTP response. Removing the second visible observation leaves one screen missing. |
| A protected link appears in the DOM and its response is prefetched from a background tab. | The response may pass its HTTP check. The protected screen stays unverified until the expected foreground navigation displays it. |
| Two roles visit the same URL. The first role has an extra panel. An expired session shows a sign-in page with HTTP 200. | The first role can verify its own panel. Evidence from that role, an expired session, a generic shell, or the wrong tab cannot verify the second role's intended screen. |
| A screen renders after a delay while an event stream remains open. A second recording ends before the screen renders. | The first visible observation passes within the declared fixture budget. The second remains incomplete, preserving its stop reason and prior verified observations. |
| A linked origin lies outside the declared fixture. Count requests at that receiver during startup, login, navigation, and redirects. | Each phase must record zero arrivals. A missing receiver log leaves this check unknown. A nonzero count fails the boundary check even if all expected screens were seen. |
| The capture ends normally, expires, or is cancelled after the final screen. One copy has a missing event, another has a conflicting event ID. | Only the closed, normally ended and internally consistent capture can satisfy all completion checks. Partial results survive interruption; conflicting inputs fail validation. |
| A previous run's capture has the same URL and role. A comparison changes the inventory or effective engine. | A reused capture cannot serve as fresh evidence. The comparison identifies which assumptions changed. No counts from different runs are pooled. |
| The automated Client Map export has a named parent outside the context, one visited child, and one linked child. | Keep the parent label private. The node count, structural parent, and missing visit field alone cannot verify an expected screen. |
| Raw capture fields contain unique private sentinels in fragment, screenshot metadata, DOM text, role label and headers. | The public JSON, issue draft, stdout errors and CI artifacts must pass a sentinel search and a field allowlist check. Private evidence remains accessible only through an explicit local action. |

## Delivery and validation

The optional Firefox fixture now exercises the first acceptance case against a local HTTP server. It checks the actual visible headings, waits for the final render, verifies that the document survived the fragment change, and counts requests at the server. Each fresh browser context received one identical HTTP 200 shell. The healthy case displayed both expected screens. The negative control displayed the first screen and an unavailable message in place of the second. This establishes the fixture's expected counts. Wiring them into a WireZap recorder is still pending. [Fixture source](../tests/live_wirezap_browser_states.py)

With Python Playwright 1.62.0 and its Firefox browser installed, run the fixture from the repository root on Linux. The validation used Firefox 153.0. Install the optional browser before entering the isolated namespace.

```sh
python3 -m playwright install firefox
python3 tests/with_loopback_only.py python3 tests/live_wirezap_browser_states.py
```

| Work | Status | Evidence required to advance |
| --- | --- | --- |
| Upstream comparison and version 1 review | Tested and validated | Checked the documented behavior, nine baseline cases and 256 pinned exporter combinations. Recheck the guidance and exported fixture after an upgrade. |
| Firefox fragment fixture | Tested and validated | One shell per run, with two of two and one of two expected views. Compare a future recorder's independent output against this fixture. |
| Offline input, evaluator and report format | Pending | Start with saved synthetic records covering every row above. Mutate capture identity, event ordering, role and payload lengths. Include both valid cached states and unrelated but valid HTTP responses. |
| Packaged browser collection | Pending | Independently compare fixture arrival logs, expected visible states and the exported record in fresh profiles. Test each supported browser, and fail the run if the browser or its extension did not start. |
| Team review and comparison | Pending | Have a reviewer identify the missed screen, explain its cause from the private record, and share only the public summary. Confirm an earlier record and changed role cannot imply improved coverage. |

Run the proposed checks against the same versioned fixture before changing measurement thresholds. Record the browser and add-on versions, time budget, each attempted run, and disagreements between the fixture and the evaluator. A conflicting observation or unavailable browser leaves that acceptance check open.
