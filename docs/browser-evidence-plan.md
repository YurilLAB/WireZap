# Browser coverage evidence

WireZap can now summarize a private recording of which screens a particular browser and role saw. It counts references, HTTP responses and top-level navigations separately from expected visible states. A browser capture adapter for the packaged spiders and a combined run comparison remain in progress.

## Table of contents

- [What the tools show](#what-the-tools-show)
- [Five-page discovery check](#five-page-discovery-check)
- [Good and bad site benchmark](#good-and-bad-site-benchmark)
- [Live handoff on a shared reading list](#live-handoff-on-a-shared-reading-list)
- [Museum coverage and shared-session history](#museum-coverage-and-shared-session-history)
- [Repeat crawl requests](#repeat-crawl-requests)
- [Client Spider requests](#client-spider-requests)
- [Signing in during a Traditional Spider crawl](#signing-in-during-a-traditional-spider-crawl)
- [Seeded detection corpus](#seeded-detection-corpus)
- [Stock ZAP and WireZap on the corpus](#stock-zap-and-wirezap-on-the-corpus)
- [Site editions for regression checks](#site-editions-for-regression-checks)
- [Alerts their own response disproves](#alerts-their-own-response-disproves)
- [Larger workloads](#larger-workloads)
- [Starting active scan work without waiting](#starting-active-scan-work-without-waiting)
- [Load on the site and sites that throttle the scan](#load-on-the-site-and-sites-that-throttle-the-scan)
- [Stopping, exiting and other checks of the active scan](#stopping-exiting-and-other-checks-of-the-active-scan)
- [OWASP Benchmark](#owasp-benchmark)
- [Values with a dropped last character and files that only exist](#values-with-a-dropped-last-character-and-files-that-only-exist)
- [Where a scan's time goes](#where-a-scans-time-goes)
- [Crawler measurement research and checks](#crawler-measurement-research-and-checks)
- [Repeat a paired package comparison](#repeat-a-paired-package-comparison)
- [Review a recorded browser map](#review-a-recorded-browser-map)
- [What WireZap can verify today](#what-wirezap-can-verify-today)
- [Proposed evidence record](#proposed-evidence-record)
- [What the team would see](#what-the-team-would-see)
- [Acceptance fixtures](#acceptance-fixtures)
- [Delivery and validation](#delivery-and-validation)

## What the tools show

The upstream references were checked on 6 December 2026.

Demir and colleagues compared 24 web-measurement setups and found that configuration choices affected the results. Zeber and colleagues measured differences between automated crawls and human browsing of the same domains. For WireZap this motivates recording the provider that ran and measuring HTTP arrivals and browser document requests separately. The five-page fixture measures those events on that site. [Demir et al., WWW 2022](https://doi.org/10.1145/3485447.3512214), [Zeber et al., WWW 2020](https://doi.org/10.1145/3366423.3380104)

The isolated package check exercises the Traditional and Client jobs, then runs the legacy AJAX job on the default installation and checks the Client compatibility warning. A final fresh-profile run uses a temporary installation with the separately pinned native AJAX add-on. Its native URL statistic, browser document requests and matching HAR exchanges provide independent checks. The paired package benchmark continues to compare the two default engines. [Assessment readiness by provider](assessment-evidence.md#coverage-and-finding-prerequisites)

| Engine | WireZap Linux preview | What to use as evidence |
| --- | --- | --- |
| Traditional Spider | Spider 0.20.0 is installed. | It parses HTTP responses for references. Use the HTTP capture to check a declared method, URL and expected body. Use a browser observer if the question concerns a rendered screen. |
| Client Spider | Client Side Integration 0.35.0 is installed. | Browser extension events and the Client Map can describe DOM links and fragment changes. A separate visible-condition check can establish which expected screen rendered for the recorded role. |
| AJAX Spider | The default bundle omits the separate spiderAjax add-on. | Upstream’s older browser crawler uses Crawljax. Record the actual engine when importing older assessments. |

The package inventory and distribution manifest agree on the two installed engines. ZAP recommends Client Spider for modern applications. The upstream guidance gives a reason to evaluate it on a representative site. We have yet to measure comparative recall or request volume for the two packaged engines on a real application. [Traditional Spider](https://www.zaproxy.org/docs/desktop/addons/spider/), [Client Spider](https://www.zaproxy.org/docs/desktop/addons/client-side-integration/spider/), [AJAX Spider](https://www.zaproxy.org/docs/desktop/addons/ajax-spider/), [WireZap pinned add-ons](../zap/src/main/main-add-ons.yml)


Client Spider receives browser information through the ZAP extension. Its Client Map distinguishes a reference found in the DOM, a fragment location, a redirect, and a resource loaded as content. Client History also records events such as page loads and DOM mutations. An analyst needs the type of observation to interpret a map entry. [ZAP Client Spider](https://www.zaproxy.org/docs/desktop/addons/client-side-integration/spider/), [ZAP Client Map and History](https://www.zaproxy.org/docs/desktop/addons/client-side-integration/)

ZAP's older AJAX Spider uses Crawljax. An automation plan labeled `spiderAjax` can run Client Spider when the AJAX add-on is absent. The manual and automated Client Map YAML exports also differ. For example, the automated export omits components. WireZap should record the engine that actually ran and which exporter produced an input. The automation help in WireZap's pinned Client 0.35.0 package confirms both differences. [AJAX Spider](https://www.zaproxy.org/docs/desktop/addons/ajax-spider/), [Client Side Integration automation](https://www.zaproxy.org/docs/desktop/addons/client-side-integration/automation/), [fork add-on manifest](../zap/src/main/main-add-ons.yml)

We gave the unmodified Traditional Spider 0.20.0 HTML parser two in-memory HTTP 200 responses on Java 17. One relative link produced one resolved reference pointing back to the supplied source message. Replacing the link with the same plain text produced zero references. A Java connection guard counted zero connection attempts in both cases. The Firefox fixture below demonstrates the next distinction. Both test runs reached the same two fragment locations, but only one displayed both expected screens. A map can count a reference, a navigation and a visible screen separately. [Traditional Spider](https://www.zaproxy.org/docs/desktop/addons/spider/)

We exercised the context-filtered YAML writer in that package on Java 17. A fixture with two eligible URLs produced four nodes. The export included the root and an out-of-context parent's name to preserve the tree, plus one visited and one unvisited child. Only the unvisited child had a `visited` field. Across 256 combinations of scope and visit flags on four ordinary nodes, the output matched the expected names, URLs, counts, and visit fields. An additional storage node was omitted in all cases. Raw map labels can therefore disclose information outside the intended context, and the node total includes more than visited pages. [Pinned Client Map writer](https://github.com/zaproxy/zap-extensions/blob/client-v0.35.0/addOns/client/src/main/java/org/zaproxy/addon/client/internal/ClientMapWriter.java#L70-L149)

Burp Suite Professional's crawl paths view shows the first path discovered to a location, its actions and associated HTTP messages. It can show a browser screenshot. Its regular project view combines runs, while an isolated scan has its own view. Burp documents that a fragment can change an application's screen without another server request. These are useful distinctions for a WireZap review. An isolated capture identifies which run supplied the evidence, and a browser observation can explain a screen change absent from HTTP history. This is a comparison of documented behavior. We have no head-to-head measurement of coverage or speed. [Burp Professional crawl paths](https://portswigger.net/burp/documentation/desktop/tools/target/crawl-paths), [Burp crawl settings](https://portswigger.net/burp/documentation/scanner/scan-configurations/crawl-settings)

### Good and bad site benchmark

Each spider starts at the home page of two local sites with the same navigation. Eight public routes include a link inside a collapsed archive, a button that opens more resources, release notes and a JSON catalog. A local sign-in form opens a demo session for three protected routes: the dashboard, its activity page and a profile API requested by the browser. A twelfth route has no inbound link. Reaching that control fails the benchmark.

| Site | Expected observations |
| --- | --- |
| Good | Zero findings for the three checks below. The catalog sets `X-Content-Type-Options: nosniff`. |
| Bad | The archive contains an inert credential marker in an HTML comment. The catalog contains a synthetic policy marker and omits the security header. |

The marker checks search verified response bodies. Only a matching instance in the packaged scanner's passive report earns credit for rule 10021. The fixture keeps these three labels separate in the JSON so a marker match cannot stand in for a scanner detection. Rule 10021 is a low-risk configuration check. These results measure only the declared cases. [ZAP rule 10021](https://www.zaproxy.org/docs/alerts/10021/)

Java 17 CI runs Traditional, Client and native AJAX against both sites inside a loopback-only network. Every attempt gets a fresh site, session and profile. The scorer matches response receipts, bodies and request metadata between the server and the spider's HAR. A login redirect counts as blocked. A successful response from a protected route requires the server to have accepted the demo session. HTTP retrieval and browser document requests have separate denominators. A browser document request alone cannot establish what the user saw on screen.

The CI summary shows each engine and the union of its site's three runs. The JSON also lists misses, routes and findings unique to each engine, and differences between site variants. Duplicate visits earn credit once. The team result is available only after all three runs for that site have complete evidence. It measures how the engines complement each other when they start independently from the same seed.

The first complete packaged run reached the same routes on both variants. The CI gate expects the team to retrieve all 11 eligible routes and navigate to all nine HTML pages on each site. Individual engine scores remain visible. [Packaged run and scorecard](https://github.com/YurilLAB/WireZap/actions/runs/47609626963/job/145956084572)

| Engine | Public routes | Protected routes | Bad-site labels found | Observed gap |
| --- | ---: | ---: | ---: | --- |
| Traditional | 6/8 | 0/3 | 3/3 | Missed the button-opened resources, release notes and authenticated routes. |
| Client | 8/8 | 3/3 | 3/3 | Reached the full eligible inventory. |
| Native AJAX | 7/8 | 3/3 | 2/3 | Missed the archive behind the collapsed disclosure and its credential marker. |
| Combined | 8/8 | 3/3 | 3/3 | Matched Client alone on this pair. |

All three engines produced zero scored findings on the clean site and left the unlinked control untouched. All three supplied traffic that triggered the missing-header rule on the bad catalog.

To reproduce the six runs, use the Linux archive, its expected digest, Firefox and the pinned native AJAX add-on from the [Java CI workflow](../.github/workflows/ci.yml). Supply a new output filename:

```sh
python3 tests/with_loopback_only.py python3 tests/live_wirezap_har.py \
  "$archive" --sha256 "$sha256" --spider-firefox "$firefox" \
  --native-ajax-addon "$addon" --site-pair-output "$PWD/site-pair.json"
python3 tests/summarize_wirezap_site_pair.py site-pair.json
```

### Live handoff on a shared reading list

This experiment asks whether three spiders can finish a fixed reading list with fewer duplicate requests. The loopback site serves three public documents: a guide behind an ordinary link, an archive inside a collapsed disclosure, and release notes behind a JavaScript button. A fourth page holds the index.

Traditional runs first, followed by native AJAX and Client. In the independent group every engine sees the full index. In the handoff group the runner verifies each completed engine's HAR against the server receipts and the fixed edition of each document. It passes the verified document IDs to the next index, which omits the links for documents already retrieved. A failed capture contributes no IDs. Each engine starts a fresh profile and site. The three leaf documents remain directly available with identical content in both groups.

CI runs both groups twice, reversing which group goes first for each engine in the second round. It reports successful GETs of the three documents and the number of times a different engine retrieved a document already read. An extra request by the same browser counts toward the GET total only. The comparison requires all six attempts in each round and full coverage in both groups. Passing both rounds requires fewer GETs and fewer cross-engine revisits. Request counts exclude the index and browser housekeeping. The experiment measures retrieval of public documents; the paired good/bad site separately measures login coverage and passive findings.

To reproduce it, add `--reading-output "$PWD/reading.json"` to the packaged fixture command above and choose a new output file. Render its two-round table with `python3 tests/benchmark_wirezap_reading.py summarize reading.json`.

### Museum coverage and shared-session history

The museum has 11 public pages on `museum.localhost` and five on its collection subdomain. Both names resolve to loopback inside the launcher. Visitors can follow links through exhibitions and object records, open a disclosure or activate a button that inserts a trail link. Removing one editorial link leaves its object record directly accessible. An unlinked exhibition brochure is a second control. A Firefox visitor following the controls reached 16/16 pages with the link and 15/16 without it. Neither visit requested the brochure. [Fixture and inventory](../tests/fixture_wirezap_museum.py), [Firefox navigation check](../tests/check_wirezap_museum_browser.py)

Every spider receives the museum entrance as its only starting URL. Each engine has a one-minute provider budget. The independent runs compare the URLs in the origin receipts with the packaged HTTP archive, including the host, port, request target, method, response and browser fetch metadata. The output counts successful page GETs, repeated page GETs, responses WireZap reused instead of asking the site again, and distinct routes with a browser document request. A measured row describes the observed interval. The provider's own reason for ending can be unavailable. A scope escape, a disconnected-page request, a failed process or a missing exchange prevents a team coverage verdict. [Measurement runner](../tests/benchmark_wirezap_museum.py)

The packaged baseline runs the Traditional Spider and, when requested, one browser provider. They share a ZAP session and a Sites tree. Each starts with the target and its own provider interface. The next spider receives no list of confirmed page visits from its predecessor. Browser document requests can contribute evidence about a page that the Traditional Spider already fetched. Client integration also listens for native AJAX completion and can issue direct HTTP requests for in-scope DOM references. These requests appear in the same history. A native URL statistic counts processed messages and can include repeats. [Packaged baseline](../docker/zap-baseline.py), [Client integration](https://www.zaproxy.org/docs/desktop/addons/client-side-integration/ajax-scan/), [pinned native AJAX statistic](https://github.com/zaproxy/zap-extensions/blob/06c3ade40fcc51a85d1227734c64451b95794ba2/addOns/spiderAjax/src/main/java/org/zaproxy/zap/extension/spiderAjax/automation/AjaxSpiderJob.java#L478-L494)

The shared-session control runs Traditional and Client in one packaged process. It checks a Traditional export against the museum receipts before releasing the Client job. The second export distinguishes receipts retained from the first stage, fresh exchanges for previously visited pages, and first visits. Timing identifies the interval in which a request arrived. Per-request attribution to an individual Java component needs a separate observer. The reading-list experiment above measures a publisher that deliberately changes the links it serves between runs. [Shared-session check](../tests/benchmark_wirezap_museum_session.py)

For independent runs, pass the extracted WireZap installation, the WireZap installation with the pinned native AJAX add-on, and the Firefox executable. The shared-session run takes the base WireZap installation and Firefox. The Linux launcher uses util-linux to create user, mount and network namespaces and bind a temporary hosts file inside the private mount namespace.

```sh
tests/run_museum_benchmark.sh "$wirezap" "$wirezap_native" "$firefox"
tests/run_museum_benchmark.sh "$wirezap" "$wirezap_native" "$firefox" --scope museum-only
tests/run_museum_benchmark.sh "$wirezap" "$wirezap_native" "$firefox" --omit-object-link
tests/run_museum_benchmark.sh --shared-session "$wirezap" "$firefox"
```

Stafeev and Pellegrino found that crawler rankings depend on workload, settings and resources. These fixture results apply to the tested build, browser, time budget and site edition. A general performance claim would require repeated paired measurements across more than one type of site. [USENIX Security 2024](https://www.usenix.org/conference/usenixsecurity24/presentation/stafeev)

On 7 December 2026 the local runs used WireZap `2ad7d11`, Firefox 153.8 ESR, Traditional 0.20.0, Client 0.35.0 and optional native AJAX 23.33.0. The Linux archive SHA-256 was `d152ff4661035575be7dc321f1703554dc4af2c3154c53c56bc3ff1fc6e31501`. All three independent jobs had both origins in scope. Each row below is a fresh session from the first trial.

| Provider | Public routes with verified GETs (of 16) | Routes with a browser document request | Successful page GETs | Repeat page GETs |
| --- | ---: | ---: | ---: | ---: |
| Traditional | 15 | 0 | 17 | 2 |
| Client | 15 | 15 | 49 | 34 |
| Native AJAX | 13 | 13 | 36 | 23 |

Traditional missed the button-generated trail. Client reached the trail and missed the teachers' pack. Together their HTTP receipts cover all 16 pages. Across all three jobs, browser document requests covered 15 pages. No job requested the unlinked brochure.

In a second independent run of the same package with the same scope and budgets, Client missed the trail as well. It made 54 successful page GETs, including 40 repeats, and reached 14 routes. Traditional and native AJAX repeated their first results. The combined second trial reached 15/16 HTTP routes and had browser document receipts for 14/16. The first trial used an earlier version of the grader. The repeat and both controls used the final grader, which also requires a document receipt from browser providers. Both trials met that condition. [Per-engine results for all four trials](benchmarks/museum-independent-2026-12-07.jsonl)

When only the museum origin was allowed, the independent jobs together reached all 11 eligible pages and recorded document requests for all 11. Removing the object link gave 15/15 for both measures across the independent jobs. Across the four trials, all 12 provider runs recorded zero out-of-scope origin requests and zero requests for disconnected controls.

| Shared-session case | Routes reached in Traditional stage | New HTTP routes in Client stage | Verified Client document routes | Client page GETs to previously reached routes / all Client page GETs | First-stage and fresh receipts retained in final export |
| --- | ---: | ---: | ---: | ---: | --- |
| Both origins, 16 pages | 15 | 1 | 13 | 52 / 54 | 19 / 19 and 64 / 64 |
| Museum only, 11 pages | 11 | 0 | 8 | 39 / 39 | 15 / 15 and 49 / 49 |
| Object link removed, 15 pages | 14 | 1 | 13 | 49 / 51 | 18 / 18 and 61 / 61 |

The new page in both two-origin sessions was the river trail. No shared-session run requested the brochure, departed from its declared scope, or requested the catalogue object after its link was removed. These measurements show how much traffic revisited known pages and how many of those pages received browser evidence. Skipping every previously fetched URL would discard that distinction. [Recorded shared-session results](benchmarks/museum-shared-session-2026-12-07.jsonl)

A second both-origin shared session on the same build reached 16/16 again. Client made 57 successful page GETs and 55 were to previously fetched routes. Twelve previously fetched routes received their first browser document request. The river trail was the only newly fetched page. Both exports together corroborated all 86 origin receipts.

The shared-session result lists `first_document_on_previously_fetched_pages` for routes fetched in the first stage that receive their first verified browser document request during the second. Repeated document requests for the same route contribute one label. Both HAR graders compare the fetch metadata for every receipt, including previously unseen header values. An unrecognized value can establish a matching HTTP exchange while receiving no document credit.

With Atheris installed, run the following command from the repository root to fuzz receipt retention, repeats and first document observations. It records exchanges once on the local museum and mutates the captures in memory.

```sh
PYTHONPATH=. python3 tests/fuzz_wirezap_museum_session.py -runs=25000 -seed=261207 -max_len=64
```

A further run used the consolidated Linux archive (SHA-256 `d53cfcd2785f68cef6da27ca0ae6277740ad8f570a8a6c316c178d98d58d4707`). Traditional, Client and native AJAX independently reached 15, 15 and 13 pages. All three missed the button-generated river trail, so the combined result was 15/16. They made 2, 36 and 23 repeat page GETs respectively. In a shared session restricted to the primary museum host, HTTP coverage was 11/11. All 40 Client page GETs revisited pages Traditional had already fetched, and nine pages gained their first browser-document evidence. All 65 origin receipts were corroborated. The excluded subdomain and unlinked brochure received zero requests. With both origins allowed in a fresh shared session, Client reached the river trail after Traditional, giving 16/16 combined HTTP coverage. Of 54 successful Client page GETs, 52 revisited previously fetched pages. Twelve of those pages supplied their first browser-document evidence. All 83 receipts matched.

### Repeat crawl requests

Almost every repeat page GET on the museum fixture asked again for a response the same spider had received a few seconds earlier, with the same cookies. Origin receipts and a Chromium network log traced the repeats to three causes:

- The Client Spider replays each click path from the starting page, so it loads the entrance again before each action. The native AJAX Spider reloads pages the same way.
- The bundled PTK add-on runs its browser-side static analysis during Client Spider runs. Its browser extension fetched each page again after the page loaded, with `Sec-Fetch-Mode: cors` and `Sec-Fetch-Dest: empty`.
- The Traditional Spider job requests its starting URL before the spider starts, and the spider then fetches both `http://host` and `http://host/`.

WireZap keeps a short-lived inventory of the responses each spider receives. When the Traditional, AJAX or Client Spider repeats a `GET`, WireZap can answer it with a recorded response instead of asking the site again. A match has the same URL, cookies, `Authorization` field and the request fields the response names in `Vary`. The scheme and host compare case-insensitively, a default port matches no port, and an empty path matches `/`, as in RFC 9110, section 4.2.3. [Crawl response inventory](../zap/src/main/java/org/zaproxy/zap/network/CrawlResponseReuse.java)

The first version (`abe086f`) reused any complete response for 60 seconds, including responses marked `no-store`. A review on 9 December 2026 rated that risky, along with stale pages on dynamic sites, responses in flight during an invalidation or a change of session, reused exchanges that skipped the sender's listeners, and memory use. The inventory now reuses a response only when all of these hold:

- **The site allows it.** A response with `no-store`, `no-cache` or `Pragma: no-cache`, or whose `max-age` or `Expires` has passed, is never reused (RFC 9111, sections 4.2 and 5.2.2). Start WireZap with `-config wirezap.crawl.reuse.uncacheable=true` to reuse such responses under the remaining rules.
- **The site gave a lifetime, or the page proved stable.** A response with `max-age`, `Expires` or a `Last-Modified` date is reused within that lifetime, as a browser cache would; for `Last-Modified` the lifetime is a tenth of the time since the change (RFC 9111, section 4.2.2). Without a lifetime, the site must first send the same response twice. The copy then answers only requests the crawler repeats itself, such as a reset to the starting page or an extension's fetch (`Sec-Fetch-Site` absent or `none`), never a link the crawler clicks or a request a page makes. It is never older than the time the site was seen to keep the response unchanged. One narrow exception: for one second after a browser spider receives a page for a document request, the browser's own read of the same page (`Sec-Fetch-Site: none` and `Sec-Fetch-Dest: empty`), such as PTK's extension reading the page's source, gets the response the browser received. That read then no longer repeats at the site a page whose request changes it, such as a link that adds to a cart. This is on by default since a paired trial on 9 December 2026 found the same coverage with it; `-config wirezap.crawl.reuse.browserReads=false` turns it off. [The browser's read of a page it has just loaded](#the-browsers-read-of-a-page-it-has-just-loaded)
- **The page has not changed.** Each response is reused at most three times before the site is asked again. A response that differs from the recorded one marks that request as changing for the rest of the session and removes every entry for the host.
- **Nothing may have changed the site's state.** A request with any method other than `GET`, `HEAD`, `OPTIONS` or `TRACE`, from any part of WireZap, removes the entries for its host before it is sent and again after it completes. A response that sets a cookie removes the entries for its host and cookie domain, including a redirect the sender followed. A WebSocket upgrade or an event stream stops reuse for that host for the session. Opening or creating a session clears the inventory. A response that was in flight when any of these happened is not stored.
- **The right spider and request.** Each spider is answered only with responses it received itself. A sender with a cookie jar of its own, as the Traditional Spider keeps for each scan by default, is answered only with responses that same sender received: the jar's cookies are added when the request goes out, so they cannot be compared. A browser's document request (`Sec-Fetch-Dest: document`) is answered only with a response that a document request also received, so the first navigation to each page still reaches the site and counts as browser evidence. A shared-session run without this rule showed why it matters: browser document receipts fell from 14 routes to 6.
- **Only plain requests.** The inventory keeps only complete `200` responses of up to 2 MiB, never the final response of a redirect the sender followed. It skips `Vary: *`, truncated bodies and requests with conditional, `Range` or `no-store` fields. A request that asks to revalidate, such as a reload with `Cache-Control: max-age=0`, still goes to the site, and its response confirms or replaces the recorded one. The Traditional Spider's default `Pragma: no-cache` and `Cache-Control: no-cache` fields, which ZAP adds to every request it builds, do not count as a request to revalidate. A spider that sends requests as a user, with the global HTTP state or to a download file always asks the site.

The inventory records each response as the site sent it, before any other HTTP sender listener changes it. For a reused exchange WireZap notifies the listeners in their usual order, as if the site had answered: first of the request, then of the response. If the request listeners change the URL, cookies or credentials, WireZap sends the request instead and tells the listeners of its response, but not of the request a second time. WireZap chooses the stored response before it tells the request listeners and checks it again when it applies it. If the response was removed, replaced or expired in the meantime, the request goes to the site. That covers a request a listener sent, such as a sign-in, a new session, a newer response, a cookie or an unsafe request from another component. Each use counts against the response's three uses only when it is applied. A request a listener sends while being notified is not itself passed to the listeners, as in ZAP's own sender. A reused exchange has an `Age` field, as RFC 9111, section 5.1, requires of a stored response, and a `Cache-Status: WireZap; hit; ttl=N` member after any the site sent (RFC 9211), where `N` is the seconds it may still be reused. Its history note gives the time of the original response. It is not marked as received from the target, so passive scan rules check its request but not its response, which they checked when it first arrived.

The inventory holds at most 2,048 entries and 64 MiB. It counts text at two bytes a character and 768 bytes for each entry's objects, and does not copy a body over the 2 MiB limit. It keeps each body in pieces of up to 64 KiB, because Java's garbage collectors give a large array whole heap regions: a 2 MiB body held in one array took up to twice its size. The sets of changing requests and live hosts, and the per-host counters, hold at most 4,096 items each, stored as SHA-256 digests.

Start WireZap with `-config wirezap.crawl.reuse.maxAge=0` to turn the inventory off, or give another number of seconds. The statistics `stats.wirezap.crawl.reuse.served`, `.stored`, `.confirmed`, `.changed`, `.invalidated` and `.discarded` count its work.

The fixture graders accept a reused exchange only as a copy. Its single `Age` value must be a whole number, and it must repeat the receipt of an exchange in the same capture that reached the origin, with the same URL and body, a `GET` and status `200`. A copy never counts as a page GET, a document request or a finding. A second entry for one receipt without `Age` is still rejected as a replay. The museum graders report copies as reused page responses, and the five-page check reports them as `reused_copies`. The site pair and reading list use the same rule. Pass `--chrome` to either museum runner to drive the browser spiders with Chrome instead of Firefox. [Independent grader](../tests/benchmark_wirezap_museum.py), [shared-session grader](../tests/benchmark_wirezap_museum_session.py), [site pair and reading list](../tests/evidence_wirezap_site_pair.py), [five-page check](../tests/live_wirezap_spider_discovery.py)

The offline HAR evaluator recognizes a reused exchange by its `Cache-Status` member and a browser cache hit by Chromium's markers. It prefers an exchange that reached the origin. A copy verifies a route only when no such exchange does, and the report then counts the route under `reached_from_copies`, apart from fresh origin evidence. A document copy can only follow a document request that reached the site, so the session also holds the original exchange; an export filtered by time or context can still leave it out. [HAR evaluator](../tools/wirezap/har.py), [offline assessment evidence](assessment-evidence.md#route-evidence-from-a-recorded-har)

#### First version, 8 December

On 8 December 2026 one machine ran the earlier build (`6998b64`) and the first version (`abe086f`, Linux archive SHA-256 `b48ce53b5adccf142ffd7c3dcd1026a938e70c3745e1df49bd3747f1da512349`) with Chrome for Testing 158, both origins in scope and the budgets above. Each run is a fresh independent session. The two runs after the change are listed together. [Recorded independent results](benchmarks/museum-independent-2026-12-08.jsonl)

| Provider | Build | Routes with verified GETs | Routes with a browser document request | Page GETs at the site | Repeat page GETs | Reused page responses |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Traditional | Before | 15 | 0 | 17 | 2 | 0 |
| Traditional | After | 15, 15 | 0, 0 | 15, 15 | 0, 0 | 2, 2 |
| Client | Before | 15 | 15 | 49 | 34 | 0 |
| Client | After | 14, 16 | 14, 16 | 14, 16 | 0, 0 | 36, 34 |
| Native AJAX | Before | 13 | 13 | 36 | 23 | 0 |
| Native AJAX | After | 13, 13 | 13, 13 | 13, 13 | 0, 0 | 23, 23 |

These savings relied on reusing responses marked `no-store`: the museum fixture sends `Cache-Control: no-store` on every response. The current default honours that field, so it no longer reproduces them (see below). After the change, each spider sent one GET to the site for each page it reached. Coverage stayed within the spread of earlier trials. In the first run after the change, the Client Spider missed the button-generated river trail, as it did in the second trial on 7 December. In the second run it reached all 16 pages, including the teachers' pack. Together the three spiders reached 16 pages before the change and 15 and 16 after, with document requests for 15, 14 and 16. Every origin receipt matched, and no run left the declared scope or requested a disconnected control.

In the shared session, the Client stage made 60 page GETs before the change, 58 of them to pages Traditional had already fetched, and 23 in each of two runs after it. Its repeat page GETs fell from 44 to 7, and it reused 31 page responses. Each remaining repeat is a page the browser first fetched with `Sec-Fetch-Mode: cors` and then opened as a document. Browser document requests covered 14 routes before the change and 13 in both runs after. Two further runs of each build, counted from the origin receipts, gave 13 document routes each, with 54 Client page GETs before the change and 23 after. In those two earlier-build runs the Client Spider did not open the print workshop either, the route the recorded runs after the change also missed. The whole session made 89 origin requests before the change and 50 after. [Recorded shared-session results](benchmarks/museum-shared-session-2026-12-08.jsonl)

#### Hardened version, 9 December

On 9 December 2026 the same machine ran the hardened inventory (core JAR SHA-256 `b6a27fd2d8becb0f9cbf78109e38e8f95c52b6ac89db18bb1da39151102797f6`) with Chrome for Testing 158. That build differs from the committed code in two ways that do not change which responses are reused: two checks it had were later removed as redundant, as mutation testing showed, and it kept each body in one array instead of 64 KiB pieces. A shorter run on the final code is described below. Each museum run is a fresh independent session with both origins in scope. The museum runners now take `--no-cache-control`, which serves the same pages without `Cache-Control`, as many sites do, and `--config KEY=VALUE` for a ZAP option. [Recorded independent results](benchmarks/museum-independent-2026-12-09.jsonl), [recorded shared-session results](benchmarks/museum-shared-session-2026-12-09.jsonl)

| Provider | Pages and setting | Routes with verified GETs | Routes with a browser document request | Page GETs at the site | Repeat page GETs | Reused page responses |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Traditional | `no-store`, default | 15 | 0 | 17 | 2 | 0 |
| Traditional | No `Cache-Control`, default | 15, 15 | 0, 0 | 17, 16 | 2, 1 | 0, 1 |
| Traditional | `no-store`, opt-in | 15, 15 | 0, 0 | 16, 16 | 1, 1 | 1, 1 |
| Client | `no-store`, default | 16 | 16 | 50 | 34 | 0 |
| Client | No `Cache-Control`, default | 16, 16 | 16, 16 | 48, 50 | 32, 34 | 1, 0 |
| Client | `no-store`, opt-in | 15, 15 | 15, 15 | 55, 48 | 40, 33 | 0, 1 |
| Native AJAX | `no-store`, default | 13 | 13 | 36 | 23 | 0 |
| Native AJAX | No `Cache-Control`, default | 13, 13 | 13, 13 | 30, 30 | 17, 17 | 6, 6 |
| Native AJAX | `no-store`, opt-in | 13, 13 | 13, 13 | 30, 30 | 17, 17 | 6, 6 |

The opt-in is `-config wirezap.crawl.reuse.uncacheable=true`. With `no-store` honoured, the default reused nothing, so the spiders made 17, 50 and 36 page GETs, against 17, 49 and 36 for the build without reuse. Most remaining repeats are the Client Spider clicking links it has followed before. Without a lifetime from the site, WireZap no longer answers those, because a click can follow an action that changed the page, as signing in does. Native AJAX had six responses answered; on the changing site below, every native AJAX copy was a reset to its starting page, a navigation the crawler starts itself. Together the spiders reached 16 pages with 16 document routes in each default run, and 15 and 16 pages with the opt-in. In those two opt-in runs the Client Spider missed the button-generated river trail and the teachers' pack, routes it has missed before. Every origin receipt matched, and no run left the declared scope or requested a disconnected control. In the shared session, the Client stage made 57 page GETs with `no-store`, and 54 both without `Cache-Control` and with the opt-in. It reused none, with 13 document routes each time.

##### A changing, signed-in site

The museum never changes, so it cannot show a stale reuse. A second loopback fixture does. Its exhibits page turns to a new room every eight seconds. A visitor cookie is set on the first visit. Links sign the visitor in and out on the server alone, without a new cookie, and the sign-out page is the same each time. Another link adds to a cart, a form posts to empty it, and the news page is `no-store` with a new nonce on each load. Every page states the version of the state it shows, and the site records when each state changed. The grader counts a reused copy as stale when the state it shows had changed more than 0.25 seconds before the crawler asked for it. It also counts copies of pages whose request changes the site, and checks its own record against every response that reached the site. [Fixture](../tests/fixture_wirezap_dynamic.py), [benchmark and grader](../tests/benchmark_wirezap_dynamic.py), [recorded results](benchmarks/dynamic-reuse-2026-12-09.jsonl)

Each spider ran for up to three minutes with reuse off (`maxAge=0`), by default and with the opt-in, in two rounds on fresh sites and profiles. In the second round the sign-in page also links the member pages, because the crawlers did not open the members page again after signing in.

| Spider | Round | Page GETs: off, default, opt-in | Repeat GETs | Reused: default, opt-in | Pages reached of 13 | Stale copies |
| --- | ---: | --- | --- | --- | --- | ---: |
| Traditional | 1 | 13, 13, 13 | 1, 1, 0 | 0, 0 | 9, 9, 9 | 0 |
| Traditional | 2 | 18, 18, 18 | 1, 1, 1 | 0, 0 | 13, 13, 13 | 0 |
| Client | 1 | 41, 34, 39 | 26, 20, 22 | 7, 8 | 9, 9, 9 | 0 |
| Client | 2 | 85, 74, 84 | 60, 50, 55 | 12, 16 | 13, 13, 13 | 0 |
| Native AJAX | 1 | 22, 19, 19 | 11, 8, 8 | 3, 3 | 10, 10, 10 | 0 |
| Native AJAX | 2 | 23, 20, 20 | 12, 9, 9 | 3, 3 | 10, 10, 10 | 0 |
| Traditional then Client | 1 | 99, 93, 82 | 61, 53, 46 | 13, 7 | 13, 13, 13 | 0 |
| Traditional then Client | 2 | 108, 101, 111 | 66, 59, 65 | 8, 12 | 13, 13, 13 | 0 |

None of the 24 runs produced a stale copy, a reused copy of a page whose request changes the site, or a disagreement between the grader's record and the site. Each spider reached the same pages in all three settings of a round. In the second round the Client Spider and the shared session signed in, added to the cart, emptied it, opened the statement and signed out in every setting. The reused responses were the crawler's own resets to the starting page and the PTK extension's fetches of pages with a lifetime: the about page and the exhibit rooms. An earlier version of the rules, which reused a confirmed response for any request for up to 60 seconds, served the exhibits page 11 and 14 seconds after it had turned to a new room. The rule that limits a copy's age to the time the site was seen to keep it unchanged removed those. The rule for clicks makes sure that a click after signing in reaches the site.

A third round used the final code (core JAR SHA-256 `ff235e19e9f5f9b243b16f923ebdae821af45fce9892a2ccac453097a99f7edc`), which keeps bodies in 64 KiB pieces. It ran each spider by default and with the opt-in on the second edition. All eight runs reached the same pages as in round 2: 13 for Traditional, Client and the shared session, and 10 for native AJAX. No run produced a stale copy, a copy of a page whose request changes the site or a disagreement with the site's record. Page GETs by default and with the opt-in were 18 and 18 for Traditional, 65 and 81 for Client, 20 and 20 for native AJAX, and 115 and 102 for the shared session. The same build ran the museum once without `Cache-Control`. Traditional, Client and native AJAX reached 15, 14 and 13 pages with 16, 49 and 30 page GETs; together they reached 15 pages, 14 of them with a document request. The Client Spider reused no page response in that run, and it missed the print workshop and the river trail, routes it has missed before.

A fourth round tested the option that answers the browser's read of a page it has just loaded, on the second edition. It compared the build before the option (core JAR SHA-256 `b736513a5756bd788908fb41c90f5efae60acd7aa1c3e7249697ebc1ee9145c6`) with one that always answered such reads (`d9a6be48dd5dddc45d68557ee76ad60dd9cda9e807883f78cdd144ab451b4ec9`), with the Client Spider and the shared session for one minute each. The second build ran by default and with the opt-in for uncacheable responses, twice each, and the first build by default, twice. No run produced a stale copy, a refused form or a disagreement with the site's record.

With reads answered, every Client Spider run had three copies of pages whose request changes the site: two of adding to the cart and one of signing in. Every shared session had one, of adding to the cart. The grader now also counts, as `side_effect_reads_after_load`, the copies that answered the browser's own read of a page whose load had reached the site at most a second before, with the same body. Every one of these copies was such a read, 27 to 60 milliseconds after the load, so none stood in for an action. On the earlier build those reads reached the site and repeated the action: in each Client Spider run the extension added to the cart twice more and signed in once more.

In one minute the Client Spider made 42 and 44 page GETs with reads answered, against 51 and 50 before. It reached 11 and 11 of the 13 pages, against 12 and 12: in both runs with reads answered, the minute ended before the Client Spider clicked the link to the exhibit room, which the earlier build's runs clicked 55 seconds in, as their last new page. With three minutes, as in the earlier rounds, two more runs with reads answered reached all 13 pages, with 74 and 60 page GETs and no stale copy; their eight copies of state-changing pages were all reads after a load. The shared sessions reached all 13 pages in every run, with 83 to 88 page GETs in both builds. [Client Spider requests](#client-spider-requests)

To repeat, run the benchmark in a loopback-only namespace with the Linux distribution, a copy with the native AJAX add-on, and a browser:

```sh
unshare --net -- python3 tests/with_loopback_only.py --inside "$(readlink /proc/self/ns/net)" \
  python3 tests/benchmark_wirezap_dynamic.py /path/to/distribution /path/to/native-distribution \
  /path/to/chrome --chrome --minutes 3
```

##### Flask and Django sites

The changing site above is written for the test. Two further sites use real frameworks as they ship, with the same state record and grader, and the grader also counts forms the site refused, which a reused page with an old CSRF token or one-time value would cause. [Flask site](../tests/fixture_wirezap_flask.py), [Django site](../tests/fixture_wirezap_django.py), [benchmark](../tests/benchmark_wirezap_frameworks.py)

- **Flask 3.1.3** keeps the visitor, the sign-in and a CSRF token in its signed cookie session, as Flask-WTF and Flask-Login do, so every page carries `Vary: Cookie` and signing in sends a new cookie. Its sign-in and sign-out are forms with the token. A bearer token signs in on pages and on a JSON API, and the account page revokes the visitor's tokens. A script page asks for a token and reads the API with it. The catalogue answers `If-None-Match` through Werkzeug, the board form takes a one-time value, a deals page turns every eight seconds, and a link removes items from the cart.
- **Django 6.1.4** uses `django.contrib.auth`'s login and logout views, which send `Cache-Control: no-store` and its companions, a sign-up form that signs the new reader in, and `login_required` pages. Signing in starts a new session, and signing out is a form. The session, CSRF, messages, `ConditionalGetMiddleware` and `CommonMiddleware` layers run as configured by default. Django masks its CSRF token differently in each response, so a signed-in page with a form is never the same twice, and its `ETag` never repeats.

The benchmark signs in three ways. With `forms`, the crawler signs in or up through the forms it finds. With `bearer`, ZAP sends a token the Flask site issued on every request, through `ZAP_AUTH_HEADER_VALUE`, as a packaged API scan does. With `user`, a ZAP context user signs in through Django's login form, CSRF token included, and both spiders crawl as that user; sign-out is left out of the context, as a scan with a user does. CI installs both frameworks from hash-pinned wheels and runs the sites' tests in a job of its own.

On 9 December 2026 each combination ran once with reuse off, by default and with the opt-in, with Chrome for Testing 158 and a one-minute budget for each spider, on the core JAR with SHA-256 `b736513a5756bd788908fb41c90f5efae60acd7aa1c3e7249697ebc1ee9145c6`. [Recorded results](benchmarks/frameworks-2026-12-09.jsonl)

| Site | Sign-in | Spider | Page GETs: off, default, opt-in | Reused: default, opt-in | Pages reached | Signed-in page responses | Refused forms |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Flask | forms | Traditional | 27, 27, 27 | 0, 0 | 10, 10, 10 of 15 | 0, 0, 0 | 0, 0, 0 |
| Flask | forms | Client | 59, 59, 58 | 1, 1 | 11, 11, 11 of 15 | 3, 3, 3 | 0, 0, 0 |
| Flask | forms | Traditional then Client | 117, 117, 120 | 0, 0 | 11, 11, 11 of 15 | 1, 1, 2 | 0, 0, 0 |
| Flask | bearer token | Traditional | 25, 27, 27 | 0, 0 | 10, 12, 12 of 15 | 1, 1, 1 | 3, 0, 0 |
| Flask | bearer token | Client | 59, 58, 54 | 1, 2 | 11, 11, 11 of 15 | 4, 4, 4 | 0, 0, 0 |
| Flask | bearer token | Traditional then Client | 129, 127, 129 | 0, 0 | 12, 12, 12 of 15 | 3, 3, 3 | 0, 0, 0 |
| Django | forms | Traditional | 35, 35, 35 | 0, 0 | 7, 7, 7 of 9 | 0, 0, 0 | 3, 3, 2 |
| Django | forms | Client | 62, 61, 61 | 1, 1 | 8, 8, 8 of 9 | 2, 3, 2 | 0, 0, 0 |
| Django | forms | Traditional then Client | 169, 169, 169 | 0, 0 | 8, 8, 8 of 9 | 1, 1, 1 | 4, 2, 1 |
| Django | ZAP user | Traditional | 37, 37, 32 | 0, 0 | 9, 9, 9 of 9 | 2, 2, 2 | 1, 0, 1 |
| Django | ZAP user | Client | 61, 60, 60 | 1, 1 | 8, 8, 8 of 9 | 2, 2, 2 | 0, 0, 0 |
| Django | ZAP user | Traditional then Client | 232, 223, 230 | 0, 0 | 8, 9, 9 of 9 | 3, 4, 4 | 0, 3, 1 |

None of the 36 runs produced a stale copy, a copy of a page whose request changes the site or a disagreement with the site's record. Refused forms came with reuse off too, 11 in all against 8 by default and 5 with the opt-in: the Traditional Spider posts forms it read before a sign-in or a new session changed their CSRF token. Each spider reached the same pages in all three settings, apart from one Traditional run with a bearer token that also had three refused forms with reuse off, and one shared session with a ZAP user. The inventory reused at most two responses in a run. Both frameworks send `Vary: Cookie` and set or change a cookie on many responses, and Django's masked CSRF token makes each signed-in page differ, so a page is rarely received twice unchanged.

Later that day each combination ran once more by default for the Client Spider and the shared session, on a build that answered the browser's read of a page it had just loaded (core JAR SHA-256 `d9a6be48dd5dddc45d68557ee76ad60dd9cda9e807883f78cdd144ab451b4ec9`; the committed code first did this only with `wirezap.crawl.reuse.browserReads=true` and does it by default since a later trial, see [The browser's read of a page it has just loaded](#the-browsers-read-of-a-page-it-has-just-loaded)). Each of the eight runs reached the same pages as the default run before it, with no stale copy, no copy of a page whose request changes the site and no disagreement with the site's record. On its own, the Client Spider made 44 and 41 page GETs on Flask with forms and a bearer token, and 51 and 50 on Django with forms and a ZAP user, against 58 to 61 before: it got 15, 15, 4 and 9 responses from the inventory, every one for PTK's read of a page the browser had just loaded. The shared sessions made 118, 113, 166 and 228 page GETs, against 117, 127, 169 and 223. The forms refused in three of them, 3 on Flask with a bearer token and 1 and 3 on Django, were posted by the Traditional Spider or ZAP's own sign-in, which send no Fetch Metadata and got no copies; refused forms of this kind came with reuse off too.

Two things the runs showed about signing in. The Traditional Spider signs in through a form but neither follows the redirect after it nor fetches pages it has already seen, so it reaches signed-in pages only with a bearer token or a ZAP user. The packaged scans now warn when this happens ([Signing in during a Traditional Spider crawl](#signing-in-during-a-traditional-spider-crawl)). And ZAP's form authentication replaces the anti-CSRF value in the login body wherever that text appears: a placeholder of `token` in `csrfmiddlewaretoken=token` also rewrote the field's name, and Django refused all 21 sign-ins. Give the placeholder a value that appears nowhere else in the body.

##### Vulnerability findings

A third site checks that reuse does not change what a scan finds. It is a small clinic with 15 seeded issues: nine for passive rules (missing anti-clickjacking, `X-Content-Type-Options` and CSP fields, a server version and `X-Powered-By`, a cookie without `HttpOnly` or `SameSite`, a form without an anti-CSRF token, and a private IP address), four for active rules on a named parameter (reflected XSS, SQL injection, path traversal and command injection), and two for PTK (a DOM-based XSS sink and the same internal address). Every vulnerable page has a fixed twin, and every other page is a negative. A scan runs the Traditional and Client Spiders for up to a minute each with Chrome, the passive scan, an active scan of the four rules and PTK's rule, and a JSON report. An alert that names a seeded issue (rule, page and, for active rules, parameter) is a true positive; one that names a scored rule anywhere else is a false positive. [Site](../tests/fixture_wirezap_detection.py), [benchmark and scoring](../tests/benchmark_wirezap_detection.py), [recorded results](benchmarks/detection-2026-12-09.jsonl)

| Setting | Runs | Passive found, false, missed | Active | PTK | Alert instances | Reused responses | Requests at the site | Seconds |
| --- | ---: | --- | --- | --- | --- | --- | --- | --- |
| Reuse off | 2 | 9, 0, 0 | 4, 0, 0 | 2, 0, 0 | 62, 62 | 0, 0 | 1,101, 1,103 | 126, 127 |
| Reuse by default | 2 | 9, 0, 0 | 4, 0, 0 | 2, 0, 0 | 62, 62 | 8, 9 | 1,098, 1,094 | 128, 128 |
| Opt-in | 2 | 9, 0, 0 | 4, 0, 0 | 2, 0, 0 | 62, 62 | 9, 9 | 1,095, 1,094 | 129, 129 |
| Default, PTK SAST in the active scan | 2 | 9, 0, 0 | 4, 0, 0 | 2, 0, 0 | 62, 62 | 9, 8 | 1,143, 1,144 | 129, 129 |
| Default, browser reads answered | 2 | 9, 0, 0 | 4, 0, 0 | 2, 0, 0 | 62, 62 | 10, 11 | 1,091, 1,089 | 129, 127 |
| Traditional Spider only, off and default | 2 | 9, 0, 0 | 4, 0, 0 | | 59, 59 | 0, 1 | 936, 935 | 20, 24 |

Precision and recall were 1.0 in every category of every run. The ten runs with both spiders reported the same alerts, down to the number of instances of each of 23 rules, unscored ones included; the two without the Client Spider reported the same 20 rules without PTK's three. Reuse answers only the spiders' requests, never the active scan's, and passive rules skip a reused response because they checked it when it first arrived. On this site the spiders were given 8 or 9 responses from the inventory, so the comparison is not empty, but the site is small and each rule finds its issue at once. It shows that reuse hid nothing here, not that it never could. The row with browser reads answered used a build that always answered them (core JAR SHA-256 `d9a6be48dd5dddc45d68557ee76ad60dd9cda9e807883f78cdd144ab451b4ec9`), as the committed code does with `wirezap.crawl.reuse.browserReads=true`; PTK's static analysis read copies of the pages there and still reported its two findings.

An earlier round of the same runs showed why PTK needs its own browser setting. PTK's active scan rule runs its DAST and IAST engines in a crawl of its own, with the browser `ptk.activescan.browserId` names, `firefox-headless` by default, whatever browser the spiders use. On a machine without Firefox that crawl does not start and reports nothing: PTK then found only the DOM sink, through the SAST engine in the Client Spider, and nothing at all with SAST moved to the active scan. The benchmark now passes the spiders' browser to PTK. The packaged full and API scans check that PTK's browser is installed, pick an installed one where the option is not set, and warn when PTK analysed no page or only some. [Warnings](error-codes.md#warnings-with-category-codes)

##### Checks of the code

- 198 unit tests cover the inventory, and 19 cover the sender. These include two concurrent tests in which eight threads crawl while other requests change the hosts' state. The first checks that no response older than a change completed before the request is reused. The second pauses between choosing a response and applying it, as listeners do, and sometimes changes the state in that pause. It checks that no response older than a change completed before it was applied is used. Before the check at application, that test applied 742 stale copies in one run, and a listener that signed in got the signed-out page.
- Mutation testing changed the inventory and the sender 135 ways, one at a time, 16 of them in the option that answers the browser's read of a page it has just loaded. Every change that alters behaviour now fails at least one test. Three changes showed code that could not alter behaviour, and that code was removed.
- A heap measurement compared retained memory with what the inventory counts. It used Java 21 on a 64-bit machine and measured after garbage collection, with the test data built before the starting point:

| Load | Entries | Counted | Retained |
| --- | ---: | ---: | ---: |
| 2,048 tiny pages | 2,048 | 2.1 MiB | 1.8 MiB |
| 2,048 pages with a 4 KB cookie, 1 KB of fields and 2 KB bodies | 2,048 | 43.2 MiB | 24.9 MiB |
| The same in non-Latin text | 2,048 | 39.5 MiB | 39.8 MiB |
| 60 bodies of 2 MiB | 31 | 62.1 MiB | 63.2 MiB |
| 300,000 requests over 20 hosts and 50,000 URLs, 1% of them `POST` | about 420 | at most 63.9 MiB | at most 60.7 MiB |
| 4,096 each of changing requests, live hosts and per-host counters | 0 | | 1.8 MiB |

Text in Latin script takes one byte a character in Java, so the count overstates it. Where retained memory is above the count, the difference is unused space at the ends of heap regions and objects the JVM creates once.

The first measurement of the 2 MiB bodies, with each body in one array, retained 93.4 MiB with a 512 MiB heap and 124.4 MiB with the default heap. The G1 collector puts an array of half a heap region or more in whole regions of its own, and its regions are 1 to 4 MiB at heap sizes up to 8 GiB. Kept in 64 KiB pieces, the same bodies retained between 62.5 and 66.0 MiB with G1 at a 512 MiB, 4 GiB and the default heap, and with the Parallel, Z and Shenandoah collectors.

The spiders still share only their responses and the Sites tree. A list of browser states cannot pass from one spider to the next: the Client Spider job takes one starting URL and rebuilds its own state graph, and the native AJAX Spider does the same. Both are pinned upstream add-ons.

##### Passing verified routes to the Client Spider

The Client Spider's API does accept URLs for its map (`client/action/reportObject` with a `nodeAdded` object), and a run queues every URL in its map that it has not visited. A trial on 9 December 2026 used that to pass the Traditional Spider's verified routes on. Each run crawled the museum, with pages marked `no-store`, with the Traditional Spider through ZAP's API for up to a minute. In the second setting it then reported the 12 verified routes on the museum's own origin to the client map. The Client Spider then ran in the same session with Chrome for Testing 158 for up to a minute. Each setting ran three times on the core JAR with SHA-256 `b736513a5756bd788908fb41c90f5efae60acd7aa1c3e7249697ebc1ee9145c6`. [Recorded results](benchmarks/route-handoff-2026-12-09.jsonl)

| Client Spider after the Traditional Spider | Page GETs | `navigate` | `cors` | Pages opened as documents | Pages only the Client Spider reached |
| --- | --- | --- | --- | --- | --- |
| On its own | 57, 57, 54 | 30, 30, 27 | 27, 27, 27 | 13, 13, 13 | The river trail in each run |
| Given the Traditional Spider's routes | 62, 64, 64 | 37, 38, 38 | 25, 26, 26 | 14, 15, 15 | None |

Given the routes, the Client Spider opened the print workshop, the teachers' pack and the step-free arrival page as documents, which it never did on its own. It then spent its minute on those routes and never found the river trail, which only a button reveals and which it found in every run on its own. Together the two spiders reached 15 pages with the handoff and 16 without, with 5 to 10 more page GETs. WireZap therefore does not pass routes between the spiders. Whether a longer Client Spider budget would keep both gains has not been measured.

### Client Spider requests

On 9 December 2026 the museum benchmark split each Client Spider run's page GETs by the `Sec-Fetch-Mode` the browser sent: `navigate` for its own page loads and `cors` for a script reading a page. Each run is a fresh session with Chrome for Testing 158, both origins in scope, pages marked `no-store` and a one-minute budget, on the core JAR with SHA-256 `b736513a5756bd788908fb41c90f5efae60acd7aa1c3e7249697ebc1ee9145c6`. PTK's static analysis (SAST) normally runs in the Client Spider; `-config ptk.engine.SAST.runLocation=ACTIVE_SCAN_RULE` moves it to PTK's active scan rule, where PTK's DAST and IAST engines already run. [Recorded results](benchmarks/client-spider-requests-2026-12-09.jsonl)

| Setting | Browsers | Page GETs | `navigate` | `cors` | Repeat page GETs | Pages opened as documents, of 16 | Seconds |
| --- | ---: | --- | --- | --- | --- | --- | --- |
| SAST in the Client Spider | 1 | 51, 51, 50 | 34, 34, 35 | 17, 17, 15 | 35, 35, 36 | 16, 16, 14 | 72, 73, 71 |
| SAST in the active scan | 1 | 36, 37, 34 | 36, 37, 34 | 0, 0, 0 | 21, 22, 18 | 15, 15, 16 | 73, 72, 73 |
| SAST in the Client Spider | 2 | 60, 60 | 36, 36 | 24, 24 | 44, 44 | 16, 16 | 51, 52 |
| SAST in the active scan | 2 | 37, 36 | 37, 36 | 0, 0 | 21, 20 | 16, 16 | 50, 51 |
| Shared session, SAST in the Client Spider | 1 | 57, 54 | 30, 27 | 27, 27 | 41, 38 | 13, 13 | 73, 65 |
| Shared session, SAST in the active scan | 1 | 37, 34 | 37, 34 | 0, 0 | 22, 18 | 15, 16 | 74, 73 |

Every `cors` page GET came from the PTK extension: with SAST moved, none remained. On average that cut the Client Spider's page GETs by 30% with one browser, 39% with two and 36% in the shared session. Each independent run opened as documents every page it reached, and the counts stayed within the spread of earlier trials. In the shared session the Client stage opened 15 and 16 pages as documents with SAST moved, every page it reached, against 13 of 16 in both runs with SAST in place. A second browser finished about 20 seconds sooner and, with SAST in place, added 9 page GETs, because each browser's PTK extension read the pages it loaded. The remaining repeats are the Client Spider's own navigations: it loads its starting page again before each click path. Only the pinned Client add-on can change that. The shared-session rows count only the Client stage, the requests whose receipts the first stage's export did not hold.

Moving SAST is not free, so WireZap keeps PTK's default. A baseline scan has no active scan, so with SAST moved it would lose PTK's static findings, such as the DOM-based XSS sink on the detection site below. A full scan keeps them, because PTK's active rule then runs SAST in its own crawl, but that crawl reads the pages again: the detection scans sent 1,143 and 1,144 requests with SAST moved against 1,094 to 1,098 without, with the same findings. Set `-config ptk.engine.SAST.runLocation=ACTIVE_SCAN_RULE` for a crawl whose request count matters more than PTK's static findings. More browsers finish sooner but, with SAST in the Client Spider, read more pages, so WireZap leaves the Client Spider's default of half the processors, up to eight. [Vulnerability findings](#vulnerability-findings)

#### The browser's read of a page it has just loaded

Every `cors` read above came a few milliseconds after the browser had loaded the same page. PTK's extension asks for the page it is about to analyse with `Sec-Fetch-Site: none`, `Sec-Fetch-Mode: cors` and `Sec-Fetch-Dest: empty`, as a browser does for an extension's own request. For one second after a browser spider receives a page for a document request, such a read gets the response the browser received, unless the site forbade storing it (`no-store`, `no-cache` or an expired lifetime). That is the page PTK would otherwise have read again from the site, so it analyses the same source. The option changes nothing else: the browser's loads and clicks, a page's own requests, the Traditional Spider and the active scan reach the site as before. It was first added as an option, off by default, and is on by default since the trial below; `-config wirezap.crawl.reuse.browserReads=false` turns it off. On the museum with the first committed code (core JAR SHA-256 `2dab0530a9c656b9f02353c099d37edbd16e63a28e201d28e89c8aa070ee40fd`), a run by default sent 16 such reads to the site, as before, and a run with the option sent none and answered 17 from the browser's loads. [Crawl response inventory](../zap/src/main/java/org/zaproxy/zap/network/CrawlResponseReuse.java)

On 9 December 2026 ten pairs of runs compared the build before the rule (core JAR SHA-256 `b736513a5756bd788908fb41c90f5efae60acd7aa1c3e7249697ebc1ee9145c6`) with a build that always answered such reads (`d9a6be48dd5dddc45d68557ee76ad60dd9cda9e807883f78cdd144ab451b4ec9`), which behaves as the committed code does with the option on. Each run was a fresh session of the Client Spider alone on the museum without `Cache-Control`, with Chrome for Testing 158, one browser and a one-minute budget. The two builds alternated. [Recorded results](benchmarks/client-spider-requests-2026-12-09.jsonl)

| Build | Page GETs | `navigate` | `cors` at the site | Reused page responses | Pages reached, of 16 |
| --- | --- | --- | --- | --- | --- |
| Before | 49 to 53, mean 50.5 | 33 to 37 | 15 to 17 | 0 or 1 | 16, 14, 16, 16, 15, 15, 16, 16, 16, 16 |
| Reads answered | 33 to 35, mean 34.3 | 33 to 35 | 0 | 15 to 17 | 14, 14, 15, 16, 14, 16, 16, 14, 15, 16 |

Answering the reads removed every `cors` page GET, a third of the total, and the browser made as many page loads as before. Coverage, though, averaged 15.0 pages against 15.6. The pages missed were the river trail, which a button's script reveals, in 5 of 10 runs against 1 of 10, the teachers' pack in 4 against 3, and once the step-free arrival page, which the build before did not miss in these runs. The difference could be chance (a one-sided permutation test gives p = 0.10, and 0.07 for the river trail alone), and the rule only answers reads made after a page has loaded, so no mechanism for it is known. On the [changing site](#a-changing-signed-in-site) the Client Spider reached 11 and 11 of 13 pages in a minute with reads answered, against 12 and 12, and all 13 in two runs of three minutes. So the option made no page unreachable there; what it may change is which pages a short run opens before its time runs out. But the runs did not show that coverage was unchanged, so WireZap left the option off until a larger trial, below, settled it.

In a shared session the reads of pages the browser had just loaded were answered too: all six in a run with times recorded, 34 to 40 milliseconds after each load, the first, of the starting page, 0.74 seconds after it, inside the one-second window. Most of the Client stage's `cors` page GETs in a shared session have another cause. Half a second after the Client Spider's first load, PTK's extension read every page URL the session already held from the Traditional stage, twice each about 10 milliseconds apart, with `robots.txt`, `sitemap.xml` and addresses without their trailing slash. The browser never loaded those pages, so the option leaves them alone: 20 page GETs in that run, and 20 of 26 `cors` page GETs before the change. On the [changing site](#a-changing-signed-in-site), those reads also repeated at the site the links that sign in, sign out and add to the cart, in both builds. With SAST moved to the active scan, none of these reads happen.

##### A paired trial with one build

The ten pairs above compared two builds and always ran the one without the rule first, so a difference between the builds, or a drift over time, could not be told apart from the rule. On 9 December 2026 a second trial fixed its design and its decision rule before the first run:

- One build for both arms, the packaged Linux build of `f01da59` (core JAR SHA-256 `9a3bb3e4bc820c43effe559c98eae3032af377165ac987b11c5561ac51528ec0`). The arms differed only by `-config wirezap.crawl.reuse.browserReads=true`, then an option.
- The museum without `Cache-Control`, Chrome for Testing 158, the Client Spider alone with one browser in a fresh session and a one-minute budget, as above.
- 40 pairs, back to back with nothing else running. A seeded random generator (seed 20261209) chose which arm of each pair ran first; the option ran first in 21. Six more pairs had a three-minute budget.
- Measure: the pages reached. Rule: answer the reads by default if the 95% confidence interval of the mean paired difference stays above −0.5 pages, a margin of half a page or 3% of the 16, and no page is missed significantly more often with the option (exact McNemar test, p < 0.05). With the spread of the ten earlier pairs, 40 pairs had about 89% power to clear the margin if the option changed nothing.

| Budget | Pairs | Pages, off | Pages, on | Difference, on − off | Runs reaching all 16, off and on | Page GETs, off and on | `cors` page GETs, off and on |
| --- | ---: | ---: | ---: | --- | --- | --- | --- |
| One minute | 40 | 15.70 | 15.63 | −0.08 (95% CI −0.38 to +0.23, p = 0.74) | 31 and 27 | 50.9 and 34.8 | 16.3 and 0 |
| Three minutes | 6 | 16 | 16 | 0 | 6 and 6 | 55.5 and 35.0 | 16.8 and 0 |

The interval comes from 10,000 bootstrap resamples of the pairs and p from a two-sided paired sign-flip permutation test. With the option the river trail was missed 12 times against 5 (McNemar p = 0.14), the teachers' pack 3 times against 6 (p = 0.51) and the step-free arrival page none against once. Both conditions of the rule held, so WireZap answers these reads by default since this trial; `-config wirezap.crawl.reuse.browserReads=false` sends them to the site. [Recorded runs](benchmarks/browser-reads-trial-2026-12-09.jsonl)

Every run kept its capture and ZAP's log (`--keep`), and they show why a one-minute crawl of the museum loses pages at all:

- **The crawl does not fit in a minute.** After the first visit to a URL, the Client Spider waits until no request in scope has been in flight for 2.5 seconds (`client.spider.adaptive.quiesceFirstAccess`, default 2,500 milliseconds, at most `client.spider.adaptive.timeout`, 15 seconds). A new page took 3.8 seconds on average, and Chrome was ready 1.6 seconds after the job started, in both arms. With three minutes every run finished on its own after 62 to 74 seconds, its last new page 52 to 65 seconds after Chrome was ready, so a one-minute budget, about 55 seconds of crawling, cuts off the last page or two.
- **The order of the crawl decides how much is cut.** The Client Spider reaches a page by replaying the clicks from the start page, so the order of its tasks sets how many replays a crawl needs. That order comes from a race between the reports of the links the browser extension found. On the catalogue's first object page the links to the catalogue and to the stories arrive together. In the 54 one-minute runs that opened the catalogue next, the crawl needed 16 to 18 replays and reached all 16 pages in 53. In the 15 that opened the stories first and the 11 that left the catalogue and came back, it needed 21 to 26 replays and reached 14 to 16.
- **The option does not tip the race.** The stories came first in 10 of 40 one-minute runs with the option and 5 of 40 without (Fisher's exact test, p = 0.25), and in 1 and 3 of the six three-minute runs. Replays averaged 19.2 and 18.9, and the pace and the start were the same. The pages the ten earlier pairs missed are the ones these orders cut off: the teachers' pack was the last new page in 40 of the 58 one-minute runs that reached all 16, and the river trail was missed in 14 of the 15 runs that opened the stories first.

A crawl's budget should cover the whole crawl when coverage matters: on this site two minutes would. The pages a budget cuts off depend on a race in the Client Spider whichever way the option is set.

The findings did not change either. On the build with the new default (core JAR SHA-256 `c4d8a0e0f093c7c7431ac8f75abcac61d0c2987edebf304d366c83ce37418d50`), the browser edition of the [seeded detection corpus](#seeded-detection-corpus) found the same cases in two scans by default and two with `browserReads=false`, alternating, with Chrome for Testing 158: all 3 active and all 10 browser issues, the same false positive and nothing missed. The corpus marks its pages `no-store`, so its reads still reach the site and it shows only that the default breaks nothing there. On the [clinic](#vulnerability-findings), whose pages allow storing, two full scans by default and two with the option off, alternating, each found all 15 seeded issues, PTK's two static findings included, with no false positive and the same 62 alert instances as every earlier run; the inventory served 11 and 10 responses by default and 10 and 9 with the option off. [Recorded scans](benchmarks/browser-reads-findings-2026-12-09.jsonl)

### Signing in during a Traditional Spider crawl

The pinned Spider 0.20.0, the newest release, fetches each resource once. It identifies a resource by its method, its URL without the parameters it ignores, its request headers and its body, but not by whether the crawl has signed in. When it posts a sign-in form partway through a crawl, it keeps and sends the new session cookie. It does not fetch again the pages that asked for a sign-in before then, and it drops the redirect to such a page after the sign-in as already visited. Those pages are crawled and scanned only as a visitor who is not signed in sees them. WireZap keeps the upstream Spider and reports the gap instead. [Traditional Spider](https://www.zaproxy.org/docs/desktop/addons/spider/)

WireZap's core watches the requests that the Traditional Spider sends without a context user:

- A GET answered with 401 or 403, or with a 302, 303 or 307 redirect to another path on the same origin, asks for a sign-in.
- A POST answered with a redirect that sets a cookie, whose body has a field whose name contains `pass` or `pwd`, signs in. Form, multipart and JSON bodies are read, and encoded form field names are decoded first.
- At a sign-in, the pages that asked for one since the last sign-in, and have not been fetched successfully since, are added to the statistic `stats.wirezap.spider.signin.unrevisited`, and the sign-in to `stats.wirezap.spider.signin`. A later successful fetch of such a page takes it off the count. ZAP's log names up to five of the pages. A new session forgets them, and each list keeps at most 4,096 pages.

The baseline and full scans read the count before and after a Spider run through ZAP's API and warn when it grew. The baseline's Automation Framework plan tests after its Spider job that the count is zero, as a warning, and the script prints the same warning when that test fails. The warning recommends a context file with a user (`-n` and `-U`), and the exit status is unchanged. [Error codes and warnings](error-codes.md#warnings-with-category-codes), [Sign-in watch](../zap/src/main/java/org/zaproxy/zap/network/SpiderSignInWatch.java)

On 9 December 2026 the packaged Linux build (core JAR SHA-256 `9a3bb3e4bc820c43effe559c98eae3032af377165ac987b11c5561ac51528ec0`) ran the baseline script for one minute against the [Flask and Django sites](#flask-and-django-sites) and a five-page site without a sign-in:

| Site | Mode | Result |
| --- | --- | --- |
| Flask shop | Plan | The test failed `[1 != 0]` and the script warned of one page. ZAP's log named `/account`, which the home page links to and which redirects a visitor who is not signed in to the sign-in page. |
| Flask shop | API | Warned of one page. |
| Django library | Plan | Warned of one page. ZAP's log named `/shelf/`. The Spider signed in through `/accounts/login/?next=/books/3/`, which a book page links to as "Sign in to borrow". |
| Site without a sign-in | Plan and API | No warning. |
| Django library with `-n` and `-U` | API | No warning. The Spider crawled as the context file's user, signed in by ZAP's form authentication, and `/shelf/` answered 200 twice. |
| Django library without a user | API | No warning. Every sign-in and sign-up form the Spider posted failed, with 200 or 403, so it never signed in. `/shelf/` answered 302 once. |
| Flask shop with `-I` | Plan | Warned of one page. The script exited 0, as `-I` asks when only warnings remain. |

The rules are a heuristic, so the warning is advice. They miss a sign-in that answers 200 instead of redirecting, as JSON sign-in APIs often do, a password field with another name, and a page that shows its sign-in form with status 200 or sends the visitor to another origin, as single sign-on does. A form with a password field that is not a sign-in, such as a password change, counts as one when it redirects and sets a cookie. The 43 unit tests of the watch cover each rule and its edges. Of 30 changes to the code, 28 failed a test. In the other two, the pages that asked for a sign-in are kept after it, or a message without a response is read; neither changes what is counted.

### Seeded detection corpus

The clinic in [Vulnerability findings](#vulnerability-findings) has 15 issues, and every rule finds its issue at once, so it cannot show a lost detection or a new false alarm. The corpus has 369 cases in 43 classes. Its server edition serves 343: 161 seeded issues (90 for passive rules, 71 for active rules), a fixed twin for 152 of them, and 30 decoys that look like an issue but are safe, such as a JSON response that echoes its input, a public font with `Access-Control-Allow-Origin: *`, or a version number that looks like a private address. Its browser edition serves 26: ten DOM sinks for PTK with their twins, and three server issues behind links that only a script or a button creates. Each class has several variants: SQL injection on numeric, quoted, `LIKE`, `ORDER BY`, error and blind pages; command injection quoted and unquoted, POST, Windows and blind; path traversal joined, absolute, prefix-checked, decoded twice and on Windows; and the like. The pages emulate what they need without running anything: SQL on an in-memory SQLite database, a shell parser for command lines, a template evaluator and a fixed file table. Like current servers, the site drops CR and LF from response fields, except on the pages built for header injection. [Site](../tests/fixture_wirezap_detection_corpus.py), [benchmark and scoring](../tests/benchmark_wirezap_detection_corpus.py), [recorded results](benchmarks/detection-corpus-2026-12-09.jsonl)

A scan of the server edition runs the Traditional Spider, the passive scan and an active scan of the classes' rules at medium strength and threshold; the browser edition adds the Client Spider and the DOM rules with the spiders' Firefox: PTK's rule, or in stock ZAP the DOM XSS add-on's rule 40026, which WireZap leaves out in favour of PTK. The policy lists both, and each installation runs the one it has. An alert's class comes from its rule or, where one rule reports different issues, from its alert reference: the CORS rule's `40040-2` is a wildcard and `40040-3` a reflected origin, and PTK's checks for SQL injection, command injection, XSS, version control files and open redirects count under those classes. An alert is a true positive when it names a seeded case of its class: the page and, for an injection, the parameter. Anywhere else it is a false positive, except where it names a seeded issue under a neighbouring class. The reflected XSS rule finds the stored XSS guestbook, which shows the input right after it is posted, and the header injection page whose split response lets an attacker write the page; those are listed as reclassified. Tests check every case on the live site: each seeded page shows its issue, and no twin or decoy does, by the class's own proof (for example a breakout marker for XSS, a `root:x:0:0` line for path traversal, an injected field for header injection).

The scan writes its alerts with a template of its own. The bundled traditional templates look up an alert's instances by its name and risk, so two alert references of one rule with the same name and risk show the first one's instances twice and lose the second's. In the first run that hid five path traversal pages, three open redirects and others. Reports 0.46.0 and upstream's main branch both do this. The scan also lifts ZAP's limit of five instances of a systemic alert for each host, because the corpus seeds six server versions on its one host; the limit only shortens a report.

Three runs of each edition on 9 December 2026 gave the same cases, false positives and reclassifications every time (Linux package `a4274c4a`, Firefox 162, loopback only):

| Edition | Category | Seeded | Found | False positives | Missed | Precision | Recall | Seconds | Requests at the site |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| Server | Passive | 84 | 83 | 12 | 1 | 0.874 | 0.988 | 123, 123, 123 | 34,653, 34,912, 35,050 |
| Server | Active | 68 | 64 | 4 | 4 | 0.941 | 0.941 | | |
| Browser | Active | 3 | 3 | 0 | 0 | 1.000 | 1.000 | 149, 147, 147 | 900, 899, 899 |
| Browser | PTK | 10 | 10 | 1 | 0 | 0.909 | 1.000 | | |

The five misses are the rules' own limits:

- A `.env` file served as `text/plain`. The `.env` rule accepts only `application/octet-stream` or no content type, as nginx and Apache send; it found the copy served as nginx serves it.
- A redirect that accepts any value starting with `/`. The redirect rule sends `//host` only at high strength.
- Razor's `@(...)` syntax, which the template injection rule does not try.
- A `PHPSESSID` in a link's query. ZAP's Spider removes session parameters before it requests a URL, and the rule reads only requested URLs; it found the `;jsessionid` path parameter.
- SQL injection in `ORDER BY`, where neither the true and false conditions nor an error change the page.

The 16 false positives of the server edition were the rules' too: the cookie poisoning rule on two pages that allow only listed languages; the error disclosure rule on the four twins that answer a generic 500 page and on a directory listing; the path traversal rule's low-confidence check on two redirect pages; the private address rule on a version number; the sensitive URL rule on a `user` parameter; the SQL injection rule on two XPath injection pages; the cross-domain rule on the public font; and Retire.js reading the version `2.31.0.min` from the name `moment-2.31.0.min.js`, whose content says 2.31.0. The browser edition's one is PTK's static analysis on a redirect whose value an allow-list checks. WireZap now drops 12 of the 16 where they are raised, because each one's own response shows that the condition the rule reports does not hold; see [Alerts their own response disproves](#alerts-their-own-response-disproves).

A later comparison run missed the stored XSS guestbook once. ZAP's persistent XSS rules post a marker into every field, read every page for it, then attack the fields whose marker they found. The guestbook showed only its last 50 posts, and in one of four logged runs ZAP ran other rules between the first two steps: their 83 posts pushed the marker off the page before the spider rule read it. The page now shows the last 1,000 posts, more than a scan sends (about 130). Six later runs, two of each edition through the comparison below and two more of the server edition, matched the baseline, the guestbook included.

Building the corpus found a core bug. Since upstream's change to avoid scanning `/path/` and `/path` at once (April 2025), rules that scan a whole host, such as the hidden file and Spring Actuator rules, scanned the last directory the scan found instead of its start, so they probed `/directory-browsing/uploads/.git/config` instead of `/.git/config`. WireZap now gives them the first node of the scan (`15682f3`); upstream's main branch still has the bug.

Java CI runs both editions on every push and fails on a regression: a case that every recorded run found is missed, a false positive is not in the recorded set, an edition does not run, or a scan does not complete. Cases found in some recorded runs only, and fewer false positives, pass and are listed as improvements. The job summary shows each category against the baseline, and the results are uploaded. After a change that should find more, run each edition three times and record the rows as the new baseline:

```sh
unshare --net -- python3 tests/with_loopback_only.py --inside "$(readlink /proc/self/ns/net)" \
    python3 tests/benchmark_wirezap_detection_corpus.py <installation> <firefox> \
    --edition server --edition browser --repeats 3 --output rows.jsonl
python3 tests/check_wirezap_detection_gate.py --write rows.jsonl tests/fixtures/detection-baseline.json \
    --note "what the rows were recorded on"
```

A new Retire.js release can list a twin's library version as vulnerable, so a bump of that add-on can need a newer twin. [Gate](../tests/check_wirezap_detection_gate.py), [baseline](../tests/fixtures/detection-baseline.json)

### Stock ZAP and WireZap on the corpus

Both products scanned both corpus editions with the same plan: the same spiders and time limits, the same list of active rules at medium strength and threshold, the same report template and `alert.systemicLimit=0`, Firefox 162, loopback only. Stock ZAP is the official 2.17.1 Linux archive, checked against the SHA-256 in the [roadmap](roadmap.md); WireZap is the package `a4274c4a`. Each product scanned each edition twice on 9 December 2026, and the one that went first alternated. A rule an installation does not have is reported by its plan as unrecognised and does not run. [Comparison](../tests/benchmark_wirezap_stock_comparison.py), [recorded results](benchmarks/stock-comparison-2026-12-09.jsonl)

| Edition | Category | Seeded | Stock found, false | WireZap found, false | Stock precision, recall | WireZap precision, recall |
| --- | --- | ---: | --- | --- | --- | --- |
| Server | Passive | 84 | 77 and 79, 13 | 83, 12 | 0.857, 0.928 | 0.874, 0.988 |
| Server | Active | 68 | 57, 4 | 64, 4 | 0.934, 0.838 | 0.941, 0.941 |
| Browser | Active | 3 | 3, 0 | 3, 0 | 1.000, 1.000 | 1.000, 1.000 |
| Browser | DOM | 10 | 8, 0 | 10, 1 | 1.000, 0.800 | 0.909, 1.000 |

| Edition | Stock seconds | WireZap seconds | Stock requests at the site | WireZap requests at the site |
| --- | --- | --- | --- | --- |
| Server | 96, 96 | 123, 123 | 22,306, 22,815 | 34,653, 35,175 |
| Browser | 163, 162 | 148, 146 | 712, 712 | 894, 900 |

WireZap found 13 server cases in both runs that stock did not:

- Nine come from rules stock does not ship. The backup file rule (10095, two cases) and the CORS rule (40040, three) are in the beta active rules add-on, and stock's plan reported both as unrecognised. The Permissions-Policy rule (one case) and the site isolation rules (three) are in the beta passive rules add-on. Stock's Linux archive has neither add-on.
- Two come from WireZap's host-scan fix (`15682f3`). Stock has the hidden file and Spring Actuator rules and ran them, but on the last directory it found, so it never asked for `/.git/config` or `/actuator/health`.
- Two are anti-clickjacking cases. Stock found two of the four in one run and all four in the other, all from the same rule (10020); WireZap found all four each time. The cause was not traced. Upstream changed how the alert tree stores alerts in `f052fa3f4`, after the 2.17.1 release branched; WireZap has that change.

The one false positive only stock reported was the HttpOnly cookie rule on the decoy that signs out by clearing a cookie with `Max-Age=0`; WireZap, with passive rules release 80 against stock's 79, did not report it. In the browser edition, stock's DOM XSS rule (40026) found 8 of the 10 DOM sinks with no false positive. It missed the string passed to `setTimeout` from the fragment and the sink fed by `postMessage`. PTK found all 10, and flagged the fixed redirect page whose value an allow-list checks.

WireZap's server scans took 27 seconds longer and sent 55% more requests. Its scans ran two active rules stock does not have, one of them the backup file rule, which asks for several name variants of every page; the time each rule took was not measured. In the browser edition, stock's DOM XSS rule took longer than PTK's. Besides those add-ons, stock ships the AJAX Spider and DOM XSS add-ons, which WireZap leaves out, and WireZap adds access control, custom payloads, HTTPS information, parameters and PTK; eight shared add-ons differ by one version, among them the active rules (85 against 84) and passive rules (80 against 79). To repeat the comparison:

```sh
unshare --net -- python3 tests/with_loopback_only.py --inside "$(readlink /proc/self/ns/net)"     python3 tests/benchmark_wirezap_stock_comparison.py measure <stock> <wirezap> <firefox> rows.jsonl     --edition server --edition browser --repeats 2
python3 tests/benchmark_wirezap_stock_comparison.py summarize rows.jsonl
```

### Stock ZAP and WireZap on DVWA

The corpus is WireZap's own site. DVWA is a vulnerable application others wrote, so it checks the comparison on a site WireZap did not build. `tests/benchmark_wirezap_dvwa_detection.py` ran both products the same way on 11 December 2026: a fresh DVWA container for every run (`vulnerables/web-dvwa`, pinned by digest in `tests/run_real_apps_benchmark.sh`), the Traditional Spider for up to 3 minutes signed in as admin, then the default active scan policy as admin, with 4 threads per host and a 15-minute cap, through the logging proxy that pins DVWA's security level to `low` (see [Vulnerability detection on DVWA](adaptive-spider.md#vulnerability-detection-on-dvwa) for what is held fixed and how modules are graded). Stock ZAP is the official 2.17.1 Linux archive, checked against its SHA-256 in the [roadmap](roadmap.md); WireZap is the Linux package of the code in `d7711bd`. The table numbers the runs in the order they ran, the two products interleaved; a first stock attempt that stopped on a harness error (stock has no `verification` API) is not counted. No browser was installed, so neither stock's DOM XSS rule (40026) nor PTK's rule could run, and DVWA's DOM XSS module is not graded. [Recorded results](benchmarks/dvwa-stock-comparison-2026-12-11.jsonl)

| Run | Product | Modules found | Missed | Alerts | Scan requests | Active rules | Scan seconds | Answered with the sign-in page |
| ---: | --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| 1 | WireZap | 7 of 7 | none | 831 | 12,376 | 77 | 472 | not counted |
| 2 | WireZap | 7 of 7 | none | 821 | 12,360 | 77 | 467 | not counted |
| 3 | Stock ZAP 2.17.1 | 5 of 7 | brute, sqli_blind | 564 | 8,784 | 53 | 442 | not counted |
| 4 | Stock ZAP 2.17.1 | 7 of 7 | none | 558 | 8,889 | 53 | 449 | 0 |
| 5 | WireZap | 7 of 7 | none | 831 | 12,379 | 77 | 466 | 0 |
| 6 | Stock ZAP 2.17.1 | 7 of 7 | none | 568 | 8,734 | 53 | 447 | 0 |
| 7 | WireZap | 7 of 7 | none | 819 | 12,370 | 77 | 465 | 0 |
| 8 | Stock ZAP 2.17.1 | 7 of 7 | none | 561 | 8,790 | 53 | 447 | 79 |
| 9 | WireZap | 7 of 7 | none | 831 | 12,375 | 77 | 470 | 0 |
| 10 | Stock ZAP 2.17.1 | 7 of 7 | none | 586 | 8,730 | 53 | 450 | 0 |

Both spiders made the same 51 requests and left the same 56 URLs in the Sites tree, so the scans started from the same place. What the runs show:

- **WireZap found all seven graded modules in every run, stock in four of five.** In stock's first run the SQL injection rule (40018) missed the brute-force form and the blind SQL injection: it sent 663 requests in 5.2 seconds, where its other runs sent 627 to 643 in 8.5 to 9.9 seconds. That run came before the harness counted answers with the sign-in page, so whether its session was lost is not known.
- **Stock ZAP's scan sometimes went on without the session; WireZap's never did.** In run 8 DVWA answered 79 of stock's requests with its sign-in page, 78 of them from the SQL injection rule. That rule then raised 5 alerts instead of 3, one of them SQL injection on the command injection page, where DVWA runs no SQL. In the three WireZap runs counted, no request was answered with the sign-in page. Stock 2.17.1 still has the cookie race WireZap fixed (see [Requests sent without the session cookie](#requests-sent-without-the-session-cookie)): a request that copies the user's cookies while another answer is being written back goes without the session cookie.
- **Stock found the guestbook's stored XSS in two runs, WireZap in none.** Both report reflected XSS on the guestbook in every run, which the grading counts. The two products ran the three persistent XSS rules in the same order, and their priming rule (40016) sent the same 31 requests, but in WireZap's runs the rule that looks for the primed values (40017) found none, so the attack rule (40014) sent nothing; in stock's two runs it found them, and the site received 175 and 119 requests from it instead of 63. The earlier rounds on DVWA show the same: after the Traditional Spider, WireZap never reported the stored XSS. The cause was the crawl's Clear Guestbook request, replayed by the rules between priming and reading; WireZap now scans such requests last and finds it (see [Requests that destroy state, scanned last](#requests-that-destroy-state-scanned-last)).
- **False positives.** SQL injection on the guestbook, which escapes both its fields with `mysqli_real_escape_string`, came up in 2 of 5 runs of each. Time-based OS command injection on pages that run no command (the CAPTCHA, CSP and brute-force pages) came up on 1 page in 1 WireZap run and on 8 pages in 3 stock runs.
- **WireZap's extra alerts come from rules stock does not ship.** WireZap raised 819 to 831 alerts, stock 558 to 586. The difference is mostly the beta passive rules stock's archive lacks (per run: Cookie Slack Detector 63, Cross-Origin-Resource-Policy 39, Permissions-Policy 38, Cross-Origin-Opener-Policy and Cross-Origin-Embedder-Policy 32 each, Storable but Non-Cacheable Content 32, Storable and Cacheable Content 10) and the beta active rules (Anti-CSRF Tokens Check 8, Relative Path Confusion 5, Source Code Disclosure - SQL 2). WireZap's hidden file rule reported one file in every run and stock's none, with the same 52 requests each; the rows do not record the file, and on the corpus the same difference came from WireZap's host-scan fix.
- **WireZap's scans sent about 40% more requests in about 5% more time** (12,360 to 12,379 against 8,730 to 8,889; 465 to 472 seconds against 442 to 450), from 77 active rules against 53: the beta and alpha active rules and PTK, which stock does not ship. Stock's DOM XSS rule (40026) and PTK both need a browser and did nothing here.

To repeat a run (the harness runs stock ZAP too: it records `zap_version`, and a ZAP without WireZap's `verification` API keeps its own check of each response):

```sh
docker run -d --name was-dvwa -p 127.0.0.1:18081:80 vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7
python3 tests/benchmark_wirezap_dvwa_detection.py <installation> --upstream http://127.0.0.1:18081 \
    --proxy-port 18091 --engine spider --scan-minutes 15 --label <name> --output rows.jsonl
docker rm -f was-dvwa
```

### Site editions for regression checks

One fixed site shows how a crawler or a scan does today, but a later change can lose a page that only one mechanism reaches, or start requesting URLs that do not exist, and the totals barely move. The museum and the clinic therefore come in editions, each with an oracle of what a visitor can reach or what is seeded, and CI fails when a run falls short of the recorded baseline.

#### Museum editions

Every edition serves the [museum](#museum-coverage-and-shared-session-history) and adds one theme. The classic edition is the museum as it is; the older museum benchmarks keep using the museum fixture itself.

| Edition | What it adds | Pages to reach | Controls |
| --- | --- | ---: | ---: |
| Classic | Nothing: 16 public pages on two origins | 16 | 1 |
| Expanded | 25 pages and files, each found another way: a shop; news with a second page (`?page=2`) and an RSS feed that lists a story nothing else links; a GET search form whose results link a page; an old address that answers 301; a page that refreshes to another; a frame; a list a button loads as JSON; a link a script adds after 1.5 seconds; a link inside an HTML comment; `robots.txt`, with a disallowed folder and the sitemap's address; a sitemap that lists a page nothing else links; an object index and a PDF record on the catalogue origin | 41 | 1 |
| Members | A Friends area with light security. The sign-in form's CSRF token must match an `HttpOnly`, `SameSite=Strict` cookie; a sign-in sets an `HttpOnly`, `SameSite=Lax` session cookie; four members' pages send visitors without a session to the form; each members' page links to a sign-out; ten failed sign-ins in a minute lock the form for a minute (429 with `Retry-After`); every response adds `Permissions-Policy` and `Cross-Origin-Opener-Policy` to the museum's CSP, `X-Frame-Options`, `nosniff` and `Referrer-Policy` | 18 signed out, 22 signed in | 1 |
| Traps | An endless calendar (each month links the months either side); soft 404 pages under `/archive/` that each link a deeper copy; a printable guide whose link carries a new token on every visit; a link to a ferry origin outside the scan; `tel:`, `mailto:`, `javascript:`, `data:`, fragment, empty, padded and protocol-relative links; a script that builds `'/api/v1/exhibits/' + id`; a `data-template="/visit/{slug}"` attribute; and a retired catalogue that only a sentence names, which counts as a page to reach | 21 | 1 |
| Maze | 21 pages and files that each need something the other editions never ask for: tickets booked in two GET-form steps, where the second step checks the first; a feedback form that posts a single-use token, whose thank-you page alone links the volunteering page; a collection explorer that routes on the client with `history.pushState`; an image, an image map whose area links a page, an `<img srcset>`, a print stylesheet and the image its `url()` names; a page named only in a `Link` header and one only in a `Refresh` header; a 301, 302, 308 redirect chain; and an exhibition list linked under reordered parameters and with `;jsessionid=` in the path, where every request beyond the first-linked URL counts as an alias | 37 | 1 |

The oracle names each page and how a visitor finds it. It is never served. A reference crawler in the tests follows every mechanism the editions use, including paths written in a page's text, and reaches exactly the pages to reach, signed in and out, and no control. A second crawler with another HTML parser (lxml), where it is installed, checks that each page is reached by the mechanism the oracle names, that no response names a control, that the catalogue is named only in a sentence, and that every script the crawl relies on is allowed by its page's Content Security Policy. Pages that take no query answer any query with 404, and the site answers every HTTP method itself, so each request leaves a receipt and no unbounded family of pages escapes the counts. [Site](../tests/fixture_wirezap_museum_editions.py), [tests](../tests/test_wirezap_museum_editions.py)

A run crawls one edition with one spider and exports the session as HAR, and is graded as the museum benchmark grades it: every exchange the site answered must be in the export with its receipt, status, body and Fetch Metadata, and a page counts when the export holds its 200 response with the edition's exact body (pages whose body changes on each visit, such as the sign-in form, skip the body check). The export may also hold the folder entries ZAP adds to its Sites tree above every response, whatever its status; they are accepted and never credited. One exception: when a response shows ZAP it is signed out, ZAP signs in again, resends the request and keeps only the resent exchange, so a signed-in run's export may lack the sign-in form and the members' redirects to it; the row counts those as re-authentications. Whatever the export holds, the row also records what the site saw: control pages requested, requests outside the two origins, requests to the sign-out link the scan excludes, every URL that does not exist (404s, except the browser's own `/favicon.ico`), requests in each trap, sign-ins and lockouts. [Runner](../tests/benchmark_wirezap_crawl_editions.py)

A signed-in run signs in as the Friends member and excludes the sign-out link from the context, as a careful user would. The Traditional Spider signs in with a form user: ZAP fetches the form, puts its CSRF token in place of the placeholder in the request body and keeps the cookie. The browser spiders sign in with browser-based authentication. They have to: the Client Spider (client add-on 0.35.0) gives a context user to its browser's requests only when no authentication handler is installed, and WireZap bundles the authentication helper, whose handler signs the browser in only for a browser-based method. With a form user the Client Spider crawled the members' area signed out and reached none of its four pages; with browser-based authentication it reached all 22.

Three runs of each edition and spider on 9 December 2026 (Linux package from `0ebf1dc`, Chrome for Testing 158, five-minute spiders, loopback only) gave the same pages every time except where a spider ran out of time. Every row was graded again from its kept export on 10 December, after the changes above; the site had served the same bytes to every request the runs made, and only the traps rows changed, by counting the catalogue as a page none of them reached. [Recorded runs](benchmarks/crawl-editions-chrome-2026-12-09.jsonl)

| Edition | Spider | Pages reached | Never reached | URLs that do not exist | Trap requests | Requests at the site | Job seconds |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Classic | Traditional | 15, 15, 15 of 16 | river-signals | `/robots.txt`, `/sitemap.xml` | | 19, 19, 19 | under 1 |
| Classic | Client | 16, 16, 16 of 16 | none | none | | 51, 51, 50 | 69, 69, 63 |
| Expanded | Traditional | 36, 36, 36 of 41 | the JSON list and the page it links, the delayed link, river-signals, the PDF | none | | 39, 39, 39 | under 1 |
| Expanded | Client | 35, 35, 35 of 41 | `robots.txt`, the sitemap, the two pages only they name, the comment's page, the feed's story | none | | 128, 128, 132 | 139, 133, 134 |
| Members | Traditional | 17, 17, 17 of 18 | river-signals | `/robots.txt`, `/sitemap.xml` | | 23, 23, 23 | under 1 |
| Members, signed in | Traditional | 21, 21, 21 of 22 | river-signals | `/robots.txt`, `/sitemap.xml` | | 34, 34, 34 | under 1 |
| Members | Client | 18, 18, 18 of 18 | none | none | | 80, 73, 73 | 87, 80, 80 |
| Members, signed in | Client | 22, 22, 22 of 22 | none | `/friends` | | 79, 90, 79 | 96, 106, 97 |
| Traps | Traditional | 19, 19, 19 of 21 | river-signals, the retired catalogue | `/exhibitions/1998-catalogue.`, `/robots.txt`, `/sitemap.xml` | calendar 8; soft 404 4; tokens 4 (each run) | 39, 39, 39 | under 1 |
| Traps | Client | 17, 17, 16 of 21 | the retired catalogue, the printable guide, river-signals | none | calendar 71, 69, 70; soft 404 6; tokens 0 | 139, 136, 137 | 302, 301, 302 |

No run requested a control page, left the scan's origins, requested the excluded sign-out link or locked the sign-in form. What the editions show:

- The two spiders find different things. The Traditional Spider reads `robots.txt`, the sitemap, HTML comments and the RSS feed, which the Client Spider never looks at; the Client Spider runs scripts, so it alone reaches the JSON list, the delayed link and the button-made trail. Together they reached all 41 pages of the expanded edition. The Traditional Spider never asked for the PDF: it is six links from the start and the Spider stops at a depth of five.
- The Traditional Spider reads paths out of prose but keeps the full stop: from a sentence on the contact page it requested `/exhibitions/1998-catalogue.`, a URL that does not exist, and so missed the retired catalogue. The first version of this edition counted the catalogue as a control that no crawler should request. Finding pages a site names only in its text is what a security crawler is for, though, and a crawler that trimmed the full stop would have failed the check for doing better, so the catalogue is now a page to reach.
- The Client Spider does not stop in the endless calendar. Its depth limit is five, yet it visited 25 months, 12 either side of the linked one, loading most twice, and stopped at its five-minute limit each time, having missed the printable guide, river-signals and one or two catalogue pages that differed from run to run. The Traditional Spider stopped after 8 calendar requests, 4 soft 404s and 4 token links. Neither followed the `tel:`, `mailto:`, `javascript:`, `data:` or protocol-relative links, nor the path a script builds or the template attribute.
- Signed in with browser-based authentication, the Client Spider asked once for `/friends`, the folder above the sign-in form, which does not exist.
- The Traditional Spider signed in up to three times a run: each time it fetched the sign-in form as the member, the form showed ZAP it was signed out, so ZAP signed in again. ZAP sometimes keeps those sign-in exchanges twice, under two history types, in the export; the grader takes an exact copy as one exchange.

Firefox 161 in Java CI, two runs of each edition and spider on 10 December 2026 from a package of `f8d13d4`, reached the same pages, opened the same documents and asked for the same missing URLs as Chrome in every run that finished in time, with about as many requests. Only the time-limited Client Spider crawl of the traps edition differed, by the order the browser reported links in. Chrome's runs spent their five minutes in the calendar and never opened the printable guide. Firefox's runs opened the guide and followed its link, which carries a new token on every visit, 126 and 118 times, making 329 and 320 requests and reaching 16 and 17 pages. So the Client Spider bounds neither an endless calendar nor a link that changes on every visit; the Traditional Spider stopped after four token links in every run. [Recorded runs](benchmarks/crawl-editions-firefox-2026-12-10.jsonl)

The maze edition was added on 13 December 2026. Two runs of each spider in a WSL Docker lab (Linux package from the working tree of `19a3e2d`, five-minute spiders, loopback only) reached the same pages both times, and Chrome 159 and Firefox 162 reached the same pages as each other. [Firefox rows](benchmarks/crawl-editions-firefox-2026-12-10.jsonl), [Chrome rows](benchmarks/crawl-editions-chrome-2026-12-09.jsonl) and [Adaptive Spider rows](benchmarks/crawl-editions-adaptive-2026-12-11.jsonl), each file ending with the maze runs.

| Spider | Pages reached | Never reached | Alias requests | Seconds |
| --- | --- | --- | ---: | --- |
| Traditional | 33 of 37 | the explorer's two client routes, river-signals, the image only the print stylesheet names | 2 | 13 to 16 |
| Client, Firefox and Chrome | 32 of 37 | the image map's page, the 480-pixel image, the pages named only in a `Link` and a `Refresh` header, the print stylesheet's image | 4 | 149 to 153 |
| Adaptive, seed 7 | 32 of 37 (30 before 13 December) | all three images, the stylesheet and its image | 0 | 11 to 12 |

- Every spider booked the two-step ticket, sent the feedback form with the token its page had just given and so reached the volunteering page only the thank-you page links, and followed the 301, 302, 308 chain to its end.
- The Traditional Spider reads the `Link` and `Refresh` headers, and since 13 December 2026 the Adaptive Spider does too, which took it from 30 to 32 pages ([adaptive-spider.md](adaptive-spider.md#header-fields-embedded-resources-pacing-and-session-losses-13-december-2026)). Only the Traditional Spider misses the explorer, whose links a script makes after `history.pushState`.
- No spider fetched the watermark. The Traditional Spider fetched the stylesheet but does not read `url()` in it; the browsers load a `media="print"` stylesheet but not the images it names for print; the Adaptive Spider fetches no static image or stylesheet at all (it reads `<img>` and `srcset` since 13 December 2026, for pages that make images, but leaves files with a static extension alone).
- The browsers loaded only the `srcset` candidate a wide window needs, so the 480-pixel image, the `<img src>`, was never requested; the Traditional Spider requested both.
- The Traditional Spider puts query parameters in its own order: it asked for the exhibition list as `?page=1&sort=date` and with `;jsessionid=` in the path, never as linked, so any query reaches the list and every URL but the linked one counts as an alias. The Adaptive Spider asked once.

#### Clinic editions

The [clinic](#vulnerability-findings) has larger editions too: a health centre with services, doctors, news, leaflets, a link checker, a redirect, a JSON API, online booking, receipts, appointment confirmations, reminder previews, a language setting and a patient portal behind a sign-in, 36 pages (31 until 13 December 2026). The light security is the same in every edition: security headers on every page, a sign-in form and POST forms whose CSRF token must match a cookie, an `HttpOnly`, `SameSite=Lax` session cookie, portal pages that send visitors without a session to the form, and a sign-out link.

| Edition | Seeded issues | What else |
| --- | ---: | --- |
| Practice | 25: 14 for passive rules (the classic nine, a second cookie without `HttpOnly` in the portal, `Access-Control-Allow-Origin: *` on the JSON opening times, a booking widget loaded from another domain, a card number on a receipt and the patient's email address in a link's URL), 10 for active rules (reflected XSS and SQL injection in public pages and in the portal, path traversal, command injection, an open redirect, a reminder preview that works out the template sums it finds, and a language setting written into a header field, which both the CRLF injection and the XSS rules report because two line breaks end the fields and make the visitor's text the page) and a DOM sink for PTK on a page only a script's button opens. Three are in the portal, so a scan finds them only when it signs in | 16 pages without an issue |
| Patched | None: the same pages, links and forms with every issue fixed | Any alert of a scored rule is a false positive |
| Lookalikes | None: the patched centre and a staff blog of eight decoys | Pages that quote a password file or an SQL error, name old server versions in their text, show a version number shaped like a private address, echo input escaped in HTML and in a script, show a redirect target without redirecting, and delete a cookie; since 13 December the blog also shows a card-shaped order number one digit off, which fails the Luhn check, a template as typed, and another domain's script tag as text |

A scan signs in to the portal as the patient with a form user, excludes the sign-out link, crawls with the Traditional Spider as the patient and with the Client Spider signed out (it would need browser-based authentication, above, and PTK waits for that sign-in before it starts), waits for the passive scan, and runs the seven active rules (five until 13 December 2026) and PTK's rule as the patient. An alert scores as in the classic clinic, with two differences. The report uses the detection corpus's template, which lists every alert: the traditional templates show one alert reference's instances for every alert of a rule with the same name and risk (Reports 0.46.0), which hid an alert in the first baseline (below). And only PTK's DOM XSS modules score in the browser category: 200007, 210000, 210016, 210017 and 220000, from the add-on's own module map. PTK's other alerts, such as its note that a path is named `/status`, are listed with the rules the clinic does not score. A DOM XSS alert on a page seeded with reflected XSS is listed as reclassified, since it names that issue as it runs in the browser. [Site](../tests/fixture_wirezap_clinic_editions.py), [scan and scoring](../tests/benchmark_wirezap_detection.py), [tests](../tests/test_wirezap_clinic_editions.py)

A review of the editions on 10 December found faults in the site and the scoring as well as in the rules, and fixed them before the baseline was recorded again. The patched redirect still let a visitor off the site: browsers drop tabs and line breaks from a URL, so `/%09/evil.example/` led to `evil.example`, and in every edition a CR LF in the target added header fields of its own. The patched redirect now takes only a path on the site without control characters, and both editions percent-encode the target. A `Content-Length` of `²` and form values outside Latin-1 dropped the connection instead of answering. One lock serialised every SQL query, so a heavy query injected on one page delayed another, which a time-based rule would read as an injection there; each query now runs in its own database and stops after two seconds. The seeded link checker now runs a command split by unset shell variables (`cat$ab /etc/passwd`), as a shell does. A sign-out is logged as signed in, the state it arrived in. The first baseline had also hidden the path traversal alert on `/go` in practice and counted PTK's `/status` note and its address-shaped number on the release notes as browser findings.

The first Chrome baseline, three scans of each edition on 10 December 2026 with the package of the museum runs (`0ebf1dc`), found all 19 issues each time and gave the same false positives each time: the path traversal rule on `/go` in every edition, and in lookalikes also the private address rule on the release notes and PTK's DOM XSS module on the escaping page. Each scan also requested the excluded sign-out link two or four times ([below](#scan-browsers-and-excluded-urls)). The Chrome baseline was recorded again from the guarded scans of the trial below, with the same package and the guard's core: [recorded scans](benchmarks/clinic-19-issues-chrome-2026-12-10.jsonl)

| Edition | Seeded | Found | False positives | Requests at the site | Of them signed in | Seconds |
| --- | ---: | ---: | --- | --- | --- | --- |
| Practice | 19 | 19, 19 | none | 1,649, 1,648 | 1,421, 1,389 | 244, 245 |
| Patched | 0 | | none | 1,748, 1,747, 1,762 | 1,532, 1,528, 1,549 | 237, 241, 244 |
| Lookalikes | 0 | | PTK's DOM XSS module on the escaping page | 2,133, 2,134 | 1,903, 1,903 | 259, 256 |

Firefox 161 in Java CI, two scans of each edition from a package of `f8d13d4`, gave the same detections and false positives as the first Chrome baseline. Since `71ea486` WireZap drops alerts their own response disproves ([Alerts their own response disproves](#alerts-their-own-response-disproves)). The clinic check in CI then found all 19 issues again and listed the path traversal alert on `/go` and the private address alert on the release notes as gone. The Firefox baseline was recorded again from one scan of each edition in the CI runs of `71ea486` and `a2e2ba2`, both identical. It lists only PTK's alert on the escaping page, so the check now fails if either dropped alert comes back. With the scan browser guard ([below](#scan-browsers-and-excluded-urls)) it was recorded once more, from two CI scans of each edition in the runs of `b88fb00` and `17bd22e` (both attempts), none of which requested the sign-out link, so the check now fails any request to it. Two failed scans of those runs are left out; what went wrong in them is [below](#requests-sent-without-the-session-cookie). [Recorded scans](benchmarks/clinic-19-issues-firefox-2026-12-10.jsonl)

Every seeded issue was found, the three in the portal through attacks sent with the patient's session: every portal page answered to a request without it was the redirect to the sign-in form. No alert was reclassified. The false positives are the rules':

- The path traversal rule's fifth check (alert reference `6-5`, low confidence, run only at low and medium threshold) first sets the parameter to a made-up file name. If that answer is not a success, or mentions an error or exception, it sends the last segment of the page's own path (`go` for `/go`), then `/go` and `\go`, and reports the first that gives a success without those words. It follows redirects within the scan's scope and compares nothing else ([`PathTraversalScanRule`](https://github.com/zaproxy/zap-extensions/blob/ascanrules-v85/addOns/ascanrules/src/main/java/org/zaproxy/zap/extension/ascanrules/PathTraversalScanRule.java), ascanrules 85). On `/go` those values send the visitor on to the home page, which answers 200, so the rule judges the home page. It reports `/go` in every edition. The first practice baseline missed it because the traditional report listed the rule's second check on the leaflet download under this alert as well.
- The private address rule (2) reads `10.2.0.4` in "Release 10.2.0.4 of the booking app" as an address. Its only guard is that no dotted number comes before or after.
- PTK's DOM XSS sweep (210000) reports any inline script whose text contains the query's value, whatever the escaping: the escaping page writes the value into a script as a safe string literal.
- PTK also notes `/status` as a debug or diagnostic path (200019) from its name alone, and reads the release note's version as an address (200016). Neither is a DOM XSS claim, so neither is scored.

On 13 December 2026 the practice edition grew from 19 to 25 seeded issues on 36 pages, and the clinic's spiders from two minutes to three (above). Two scans of each edition with each browser in a WSL Docker lab (Linux package from the working tree of `19a3e2d`, Firefox 162 and Chrome 159, PTK's own crawl in Firefox, loopback only) found all 25 issues every time and gave the false positives of before, and none requested the sign-out link. [Firefox scans](benchmarks/clinic-editions-firefox-2026-12-13.jsonl), [Chrome scans](benchmarks/clinic-editions-chrome-2026-12-13.jsonl)

| Edition | Seeded | Found | False positives | Requests at the site | Of them signed in | Seconds |
| --- | ---: | ---: | --- | --- | --- | --- |
| Practice | 25 | 25 in each of 4 | none | 2,707 to 2,801 | 2,347 to 2,368 | 260 to 267 |
| Patched | 0 | | none | 2,861 to 2,955 | 2,495 to 2,526 | 259 to 265 |
| Lookalikes | 0 | | PTK's DOM XSS module on the escaping page | 3,352 to 3,470 | 3,003 to 3,056 | 275 to 286 |

What the new seeds showed while they were being recorded:

- The PII rule (10062) reads a card number followed by a full stop as a decimal number and reports nothing: `4539148803436467.` parses as one. The receipt now puts the number mid-sentence. A number one digit off, which fails the Luhn check, raised nothing on the blog.
- A language setting written into a header field is a reflected XSS hole as well as a CRLF injection: the XSS rule sends two line breaks and a script, which end the fields and become the page. Both rules report it every time, and both are seeded.
- That split desynchronised the connection. The client reads `Content-Length` bytes of the injected text, so the rest of the page waits on a kept connection, and the next request sent on it reads that rest as its answer. In one Chrome scan that request was the SQL injection rule's: it logged "An error occurred checking a URL for SQL Injection vulnerabilities" on `guage.</p></main></body></html>HTTP/1.1 500` and gave up on `/api/leaflets`, a seeded issue no other scan had missed. The language page now closes its connection and says so before the field a line break can split; a test sends two requests on one connection, and the scans above were recorded after the change, with no rule error in any log.
- The template injection rule found the sums worked out on the reminder preview and nothing in the blog's `{{ 7*7 }}`, shown as typed; the cross-domain script rule found the booking widget and not the same tag shown as text.

#### Scan browsers and excluded URLs

PTK's active rule followed the sign-out link the scan excludes. The rule starts a Client Spider crawl in a browser of its own and hands it the active scan's sender (client add-on 0.35.0, PTK 0.11.0), so the browser's requests go out with the patient's session. The Client Spider answers a URL outside the scan's context with a placeholder page only when its scope check is strict; with the default flexible check it passes such a URL on as a third-party resource, and the excluded link was one. A visit ended the patient's session, and requests went out signed out until ZAP signed in again. Each scan requested the link two or four times, half of them with the session. Without PTK's rule the same scan requested the link no times.

WireZap now keeps the browsers that an active scan starts away from the URLs the scan excludes. Each host the scan works on puts a guard on the scan's sender ([`BrowserRequestGuard`](../zap/src/main/java/org/zaproxy/zap/network/BrowserRequestGuard.java)). The guard checks only requests that reached a ZAP server, which is how a browser's requests arrive; the requests the rules build themselves are not checked. It refuses a request when the scan's context excludes its URL, or one of the scan's own exclusions (Exclude from Scan) matches it, as sent or in an equivalent form: the form RFC 3986 section 6.2.2 normalizes (case of the scheme and host, default port, percent-encoded unreserved characters, dot segments), and that form without path parameters, which servlet containers ignore, so `/a/..;/portal/sign-out` is refused too. Nothing is sent; the ZAP server answers the browser with its error page. URLs outside the context, such as a page's scripts from another site, still load, and so do URLs in the global exclusions, which only keep them out of the history. `-config wirezap.ascan.browserExclusions=false` turns the guard off, `stats.wirezap.ascan.browserExclusions.refused` counts the refusals, and the ZAP log names each refused URL.

Fifteen scans on 10 December 2026 used one package (the museum runs' with the guard's core) and Chrome 158, in an order a seed fixed before the first run: three of each edition with the guard and two without it.

| | Scans | Requests to the sign-out link | Sessions it ended | Requests sent signed out after that | Seeded issues found in practice | False positives |
| --- | ---: | --- | --- | --- | --- | --- |
| With the guard | 9 | 0 in each | 0 | none | 19 of 19 in each | as in the table above, except one scan (below) |
| Without | 6 | 2 in each | 1 in each | 7 in each: the redirect home, ZAP's sign-in page and a second visit to the link | 19 of 19 in each | the same |

The guard refused one or two requests in each guarded scan, all of them to the sign-out link. In a scan that excluded the link only through the API's Exclude from Scan, not through the context, the guarded run requested it no times and signed in once; the unguarded run requested it four times, ended the session twice and signed in twice. A page excluded only from the proxy still loaded in both. Eight more guarded scans, run two at a time, requested the link no times either. The clinic check now lists fewer requests to the link than recorded as an improvement, and both the new Chrome baseline and the Firefox baseline recorded in CI afterwards fail every scan without the guard. [Trial records](benchmarks/clinic-browser-guard-2026-12-10.jsonl)

Two of the guarded scans, one practice and one lookalikes, ran the whole active scan twice at once: from its first second the site received twice the usual requests (2,022 against 1,014 in the first ten seconds). The Sites tree held the site's host twice when the scan started, and a context scan starts one host process for each host node. The second node held `/portal`, where the plan's sign-in posts at its very start, about 100 milliseconds before the spider's first page. The Sites tree adds paths without a lock when no desktop runs (`SiteMap.addPath` is meant for the Swing event thread), so the sign-in exchange and the first page, added from two threads at once, can each create the host. This happens before the active scan starts, before any guard exists, and it hit 2 of the 42 scans and crawls of this plan run that day. In the lookalikes scan the two copies signed in 15 times between them, and the SQL injection rule read the changing pages as three false positives. Those two scans are left out of the Chrome baseline. The race is a separate fault, fixed on 11 December 2026 in two places. Without a desktop, `SiteMap.addPath` now takes the Sites tree's lock, as its find methods always did, so two threads can no longer each create the host. A scan that still meets a host twice (in a session saved by an older version, say) starts one host process for it, from both nodes, and logs a warning, so a duplicate node can no longer run the scan twice. A test that adds 400 paths from 16 threads at once creates duplicate host nodes without the lock and none with it, and two scanner tests check the one host process for a context scan and for a scan of the whole tree. [Sites tree](../zap/src/main/java/org/parosproxy/paros/model/SiteMap.java), [scanner](../zap/src/main/java/org/parosproxy/paros/core/scanner/Scanner.java)

#### Requests sent without the session cookie

The clinic check failed twice in the first three CI runs after the guard, in different ways, and passed on the third. Neither failure involves the guard.

- A lookalikes scan reported the SQL injection rule (40018) on the `page` parameter of `/blog/linux-tips`, a page that echoes the parameter and shows in its header whether the visitor is signed in. Requests the site answers signed out differ from the signed-in original whatever the parameter holds, so a comparison of signed-in and signed-out answers reads as an injection, and ZAP's sign-in check counts an answer with neither the signed-in nor the signed-out mark as signed in, so the rule judges such answers. The CI log keeps the scan's row but not the alert's requests, so this cause is inferred, from the requests measured below.
- A practice scan missed PTK's DOM XSS on `/waiting-room`. Only a script's button on `/services` opens that page, so only the Client Spider reaches it, within its two-minute limit; in that run it did not open the page. The Client Spider runs before the active scan and without the guard. On 13 December Java CI's practice scans of `19a3e2d`, which changed no part of the site, missed it in both attempts, while its patched and lookalikes crawls clicked that button 86 to 111 seconds into the two minutes; with the five pages added that day, Firefox in the lab clicked it 97 to 109 seconds in, and one of two practice scans never did. A crawl limit, not detection, decided the finding, so the clinic's spiders now have three minutes.

Signed-out answers in the active scan come from requests ZAP sends as the patient without the session cookie. To count them, three pairs of practice scans with Chrome on 10 December 2026 ran side by side, each pair the same package with the current core and with the fix described at the end of this section, and the rules' requests marked by `X-ZAP-Scan-ID`. The site answered every eighth signed-in view of its sign-in form as if signed out, which makes ZAP sign in again although the session still works (and makes the rules see the form change, hence the sign-in form alerts in one scan). Of about 800 rule requests per scan, 1, 58 and 0 arrived without a session cookie with the current core, and 2, 30 and 1 with the fix. Most came in bursts of about a second, and the 58 came in a scan that signed in only once. [Trial records](benchmarks/clinic-session-cookie-2026-12-10.jsonl)

The cause is how the network add-on (0.33.0) keeps a user's cookies. Each request copies them into a fresh cookie store, and after the answer the user's cookies are cleared and replaced with that store's (`HttpSenderApache`, `LegacyUtils.updateHttpState`). A request that copies them in the moment between another request's clear and its re-adding goes without the session cookie, and its own write-back then removes the cookie for every request until one that started earlier writes it back. The last write wins. A second, narrower gap is in core: when a response looks signed out, `User.queueAuthentication` drops the session, and form authentication publishes an empty one until its sign-in completes, so a request already on its way when that happens goes without the cookie. A first fix for that second gap was the second core of the trial above: it made no measurable difference, because the write-back race dominated. No upstream issue reports either fault.

Both are fixed since 11 December 2026:

- **The write-back.** Cookie-based, HTTP-authentication and script-based sessions now keep their cookies in a `SessionHttpState`. It reads the add-on's clear-and-re-add after a request as a change relative to what the same thread read before it. The clear removes nothing, a cookie added back unchanged is skipped (so an older copy cannot overwrite a newer value), a new or changed cookie is applied, a cookie the answer deleted is removed when the send ends (only if nobody changed it since), and a write-back of a request sent with another session's cookies is ignored. Until 11 December 2026 the deletion waited for the thread's next read, and an active scan task's thread, which ends with its task, never read again, so the cookie stayed. [Session state](../zap/src/main/java/org/zaproxy/zap/session/SessionHttpState.java)
- **Re-authentication.** While a user signs in again, threads other than the one signing in get the last session that passed its check, so a request already past `processMessageToMatchUser` keeps its cookie. Requests that start later still wait for the new session, and a session that fails its check is not handed to other threads. [User](../zap/src/main/java/org/zaproxy/zap/users/User.java)

`tests/benchmark_wirezap_session_cookie.py` measures this without a browser. It runs a site with one user, whose sign-in and every signed-in answer set four cookies, `sessionid` last. ZAP spiders it as the user, then actively scans it as the user with 10 threads for two minutes, marking rule requests with `X-ZAP-Scan-ID`, and the site logs the session cookie each request carried. With `--signed-out-every N` the site answers every Nth signed-in request as if signed out, so ZAP signs in again while other threads are sending. Each scan sent about 9,700 rule requests. [Benchmark](../tests/benchmark_wirezap_session_cookie.py), [records](benchmarks/session-cookie-2026-12-11.jsonl)

| Core | Forced re-authentications per scan | Rule requests without the session cookie, per scan | Extra sign-ins, per scan |
| --- | --- | --- | --- |
| Before (`1258f9a`) | none | 25, 29, 12, 15 | 23, 26, 7, 13 |
| Write-back fixed | none | 0, 0, 0 | 0, 0, 0 |
| Before | 65 | 13 | 12 |
| Write-back fixed | 65 | 3, 1, 0 | 0 |
| Both fixed | 65 | 0, 0, 0 | 0 |
| Write-back fixed | 199 | 9, 13, 6, 7 | 0 |
| Both fixed | 199 | 0, 0, 0, 0 | 0 |

Without either fix, the lost cookie made the site answer signed out and ZAP sign in again, which is why the extra sign-ins follow the lost cookies. Once the write-back race was gone, the re-authentication gap showed: a few requests per scan, about one for every 15 to 35 re-authentications. With both fixes, no rule request went without the session cookie. Deliberate faults in either fix (13 in all) make a unit test fail.

A review of the fixes (11 December 2026) asked three more questions, answered the same day:

- **Is a cookie the answer deleted ever left behind?** It was. The deletion waited for the thread's next read, and an active scan task's thread ends with its task, so a cookie deleted by the last answer such a thread got stayed. `HttpSender` now finishes the write-back when each send ends. A unit test sends from a thread that then ends and fails without that call.
- **What wins when answers change the same cookie at once?** The answer written back last, as in a browser; a cookie written back unchanged never overwrites a newer value, a deletion never removes a value someone changed since, and answers that change different cookies keep both changes. Unit tests run each pair of orders (two rotations, a rotation and an unchanged copy, a rotation and a deletion, a deletion and an unchanged copy, a new expiry, two write-backs interleaved cookie by cookie), and a stress test runs 12 threads of 500 requests that rotate, delete and copy cookies and checks every read against a model: each read must see every change already written back. A plain cookie state breaks that model about 6,000 times under the same load; the session state never did. Six deliberate faults in the session state each failed at least one of these tests.
- **What does keeping the last session do when the site really ends it?** The benchmark gained three stricter sites: `--end-session` (the Nth answer ends the session for real), `--single-session` (a sign-in ends the user's other sessions) and `--reuse-detection` (a request with a session the site ended ends every session of the user, as sites that treat a reused token as stolen do). Three scans of each, with both fixes and with the write-back fix alone (one package, only the `User` class differs), every 50th signed-in answer signed out:

| Site | Core | Rule requests | Without the session cookie | With an ended session | Sign-ins | Sessions revoked |
| --- | --- | ---: | --- | --- | --- | --- |
| Ends the session | Both fixes | 11,084 to 11,133 | 0, 0, 0 | 1,179, 1,192, 1,228 | 199 each | none |
| Ends the session | Write-back fix | 11,068 to 11,096 | 4, 0, 2 | 1,173, 1,192, 1,163 | 199 each | none |
| Ends the session, reuse detection | Both fixes | 11,062 to 11,108 | 0, 0, 0 | 1,204, 1,177, 1,156 | 199 each | none |
| Ends the session, reuse detection | Write-back fix | 11,053 to 11,101 | 1, 0, 2 | 1,148, 1,194, 1,157 | 199 each | none |
| One session per user, reuse detection | Both fixes | 9,905 to 9,906 | 0, 0, 0 | 0, 0, 0 | 199 each | none |
| One session per user, reuse detection | Write-back fix | 9,907 to 9,911 | 5, 2, 1 | 0, 0, 0 | 199 each | none |

ZAP signed in once for each session that ended or looked signed out, in every scan with either core: no sign-in storm. When the site ends a session, the requests already on their way with it (about six for each ending, with 10 threads) are answered signed out with either core, and ZAP sends them again after signing in, which is where the roughly 1,180 extra rule requests come from. No request carried an ended session after ZAP's new sign-in had reached the site, so reuse detection never ended a live session: requests that start during the sign-in wait for it, and the few already past ZAP's authentication step leave before the sign-in completes. Keeping the last session only turned the write-back fix's 0 to 5 cookie-less requests per scan into requests with the old session.

#### The regression gates

Java CI crawls every museum edition with the Traditional Spider and the Client Spider, the members edition signed out and signed in, and scans the three clinic editions, on every push, with Firefox, each in a network namespace with loopback only. Two checks compare the rows with baselines recorded with the same browser: the Firefox baselines come from two CI runs of each (and, for the Traditional Spider on the expanded edition, a third: below), and the Chrome baselines from the local runs above.

The crawl check compares a run only with recorded runs of the same edition, spider, sign-in state, time budget and ZAP options. It fails when a run does not complete or its export does not match the site; misses a page every recorded run reached, or no longer opens as a document a page every recorded run opened as one; requests a control page, a URL that does not exist or the excluded sign-out link that no recorded run did; leaves the scan's origins or locks the sign-in form more often than any recorded run; never signs in where every recorded run did; fails to sign in, signs in again, or requests a trap's pages or the whole site, more than twice as often as the most any recorded run did (or 10 more, and 50 more site requests, whichever is larger); or stops at its time limit when no recorded run did. Which pages a run reaches before its time limit depends on the order it explores them in, so a run that stops at the limit, where recorded runs did too, fails only when it reaches, or opens as documents, more than two pages fewer than the fewest recorded. A run that finishes in time must reach every page the recorded runs that finished in time reached. Control pages never count as coverage. The clinic check fails when a scan does not complete, misses an issue every recorded scan detected, reports a false positive no recorded scan reported, stops signing in, requests the excluded sign-out link more than twice as often as any recorded scan (or at all, where none did), or scans an edition that seeds a different number of issues than the baseline knew. Pages, detections and fewer false requests gained since the baseline pass and are listed, the clinic's fewer requests to the sign-out link among them. Both checks write a Markdown summary to the job page, and the rows are uploaded. [Crawl check](../tests/check_wirezap_crawl_gate.py), [clinic check](../tests/check_wirezap_clinic_gate.py)

The sites, graders and checks have edge-case tests of their own: odd URLs, methods and queries, the sign-in's limits, tampered exports, each check's thresholds, and models of the scan rules' own logic run against every seeded page and decoy. Deliberate faults in the crawl check's rules each failed a test. [Crawl edge cases](../tests/test_wirezap_crawl_edges_gate.py), [clinic edge cases](../tests/test_wirezap_clinic_edges_seeds.py)

After a change that should reach or find more, record new baselines from repeated runs:

```sh
tests/run_museum_benchmark.sh --editions <installation> <firefox> --minutes 5 --repeats 3 --output crawls.jsonl
python3 tests/check_wirezap_crawl_gate.py --write crawls.jsonl tests/fixtures/crawl-baseline-firefox.json \
    --note "what the rows were recorded on"
unshare --net -- python3 tests/with_loopback_only.py --inside "$(readlink /proc/self/ns/net)" \
    python3 tests/benchmark_wirezap_detection.py <installation> <firefox> \
    --edition practice --edition patched --edition lookalikes --repeats 3 --output clinic.jsonl
python3 tests/check_wirezap_clinic_gate.py --write clinic.jsonl tests/fixtures/clinic-baseline-firefox.json \
    --note "what the rows were recorded on"
```

Keep the rows next to their baseline as `docs/benchmarks/crawl-editions-<browser>-<date>.jsonl` and `clinic-editions-<browser>-<date>.jsonl`, one file per browser: a test checks that each baseline is what `--write` makes of them. Add `--chrome` and the Chrome executable, and write `crawl-baseline-chrome.json` and `clinic-baseline-chrome.json`, to check a local Chrome run the same way.

What the checks cannot tell:

- A few runs bound a page's miss rate only loosely. If three runs all reached a page, the 95% upper bound on how often a run misses it is still 63%; ten runs bring it to 26%, and it takes 59 to bring it under 5%. Evaluations of other randomised testing tools draw the same lesson: many repeated trials and a statistical test, not a few runs ([Klees et al., Evaluating Fuzz Testing](https://arxiv.org/abs/1808.09700)). A page one recorded run missed is not checked at all, so a single unlucky run hides it until the baseline is recorded again.
- Trap counts are requests, not distinct URLs: the Client Spider's 69 to 71 calendar requests were for 24 months, each opened and read again. The tokens count includes the first, legitimate visit to the printable guide.
- The expanded edition's PDF lies six links from the start, beyond the Traditional Spider's default depth of five, and the harbour bell's record page that links it lies at depth five, which the spider fetches but does not read. The spider gives a page the depth of whichever of its parallel parses claims it first, so a page on the way can be claimed one level deeper, and then the record page is never reached: the spider's debug log gave the same depths in 56 lab runs, at one, two and four CPUs, but in 2 of 33 CI runs (12 and 13 December 2026) it missed the page, and the second run's capture shows the tide-tables page claimed out of the home page's link order. The Firefox baseline records that run, so the gate no longer requires the Traditional Spider to reach that page. The expanded edition's print drafts are named only by a `Disallow` line in `robots.txt`, which a scanner reads and a polite crawler would not follow ([RFC 9309](https://www.rfc-editor.org/rfc/rfc9309)).
- The editions do not yet cover pages made by multi-step forms, a CSRF token that changes on every request, a session that expires mid-crawl, client-side routing (`pushState`), image maps, `srcset`, CSS `url()`, `Link` and `Refresh` headers, redirect chains, or the same page under several URLs (`;jsessionid`, reordered parameters). Black-box crawler studies find these, and application state, decide what scanners reach ([Doupé et al., Why Johnny Can't Pentest](https://doi.org/10.1007/978-3-642-14215-4_7); [Stafeev and Pellegrino, SoK: State of the Krawlers](https://www.usenix.org/conference/usenixsecurity24/presentation/stafeev)).

### Alerts their own response disproves

Most false positives on the corpus came from bundled scan rules, not from WireZap's own code, and each had one cause that the alert's own response shows. WireZap now checks those alerts where they are raised and drops one only when its response shows that the condition the rule reports does not hold (`AlertPrecision`). A check covers one rule or one alert of a rule, matches only the alerts with the shape that rule gives them, and keeps any alert it cannot judge, so a later version of a rule can bring a false positive back but cannot lose a finding through this code. Nothing is added or changed. `-config wirezap.alerts.precision=false` turns the checks off, and `stats.wirezap.alerts.precision.<rule ID>` counts what they dropped. Each check rests on how the issue works, never on a page's name or path:

| Rule | What it reported | Why that was not the issue | What is dropped now |
| --- | --- | --- | --- |
| Application Error Disclosure (90022) | Every status 500, by its status line alone; the rule does not read the body of a 500 | A 500 that shows no error detail discloses nothing (CWE-550 is a message that contains sensitive information) | A 500 alert whose body shows no stack frame, exception or language error page (JVM, .NET, Python, PHP, Node.js, Ruby, Go, Perl, classic ASP) and none of the rule's own patterns, after HTML and JSON escapes are undone. Two of those patterns name nothing, `internal error` and `Internal Server Error`, and do not count (since 20 December 2026) |
| Application Error Disclosure (90022) | `Parent Directory` on an Apache directory listing | The listing is the Directory Browsing rule's finding, which it reports | The `Parent Directory` alert on a page the Directory Browsing rule recognises as a listing |
| Cross-Domain Misconfiguration (10098), CORS wildcard (40040-2) | `Access-Control-Allow-Origin: *` on a font | Browsers load another site's fonts only through CORS (CSS Fonts 4, section 4.9), so a font meant for other sites needs it; with the wildcard no credentials are sent | The wildcard on a font media type; fonts sent as `application/octet-stream` or without a type keep their alert |
| Private IP Disclosure (2) | `10.4.1.2` in "Firmware release 10.4.1.2" | A number right after a version word is a version | The alert when every address it lists, everywhere it appears, directly follows a version word (version, release, build, firmware, revision) |
| Private IP Disclosure (2) | `10.0.0.0`, `172.16.0.0` and `192.168.0.0` in "your private ranges (10.0.0.0/8, 172.16.0.0/12 and 192.168.0.0/16)" | The first address of a private range, with a prefix length after it, names the range every network has, not a host | The alert when every address it lists is the first of a private or link-local range and has a prefix length after it everywhere it appears; a subnet such as `10.20.4.0/24` and a range's first address alone keep their alert |
| CSP: Wildcard Directive (10055-4) | `worker-src` too broad, for a policy with a nonce, `'strict-dynamic'` and `https:` in `script-src` | Workers fall back to `script-src`, and CSP3 (section 8.2) applies `'strict-dynamic'` to them there: its hosts and schemes, a fallback for older browsers, are ignored. The rule judges `script-src` itself that way | The alert when the only directive it names is `worker-src`, the policy has no `worker-src` or `child-src`, and the directive workers fall back to has a nonce or hash and `'strict-dynamic'` |
| SQL Injection (40018) | A quote gives status 500 and a safe value does not | A quote breaks any query language; the 500 was an XPath error | That alert when the 500 shows an XPath engine's error (the XPath Injection rule's own list) and nothing about SQL; the XPath Injection rule reports the page |
| SQL Injection (40018), boolean check | `OR 1=1` showed more rows than the original value, or `AND 1=2` fewer | The rule compares with an answer to the original value it got earlier; other requests had changed the rows in between | The alert when the original request, sent again with a request carrying the alert's attack (or the `AND 1=2` value) right after it, gets the same page, and still the kind of page it got before the scan; see [OWASP Benchmark](#owasp-benchmark) |
| SQL Injection (40018), boolean check | `launch plan AND 1=2 -- ` showed fewer rows than `launch plan AND 1=1 -- ` | A search that matches any word of its value shows other rows for the words `1` and `2`: the value was read as text | For an `AND 1=2` alert, after the check above: the attack and a second true condition made of the false one's numbers (`AND 2=2`, quotes and spacing kept) are sent. The alert is dropped when the attack still gets the original page and the second true condition gets another, with the same status; SQL gives two true conditions the same rows |
| Path Traversal (6-5) | The page's own name as the value gave 200 where a random name did not | The rule follows redirects: a page that redirects to its parameter leads back to itself | The alert when the same request, sent once more without following redirects, answers 3xx to a path that ends with the value |
| Source Code Disclosure - File Inclusion (43, beta) | The answer to a file name such as `view` differed from the answer to a random name by more than the rule's threshold (63% similar against 75%) | An endpoint that echoes its parameter, or parses it as JSON or XML, answers differently to any two values: the difference came from the value, not from a file the server read | The alert when the request with the attack's value and one with a lookalike of the same shape (letters rotated by 13, digits shifted by 5: `view` and `ivrj`) get the same status and the same page once both values are taken out; a page that includes a file answers the file's content to one and an error to the other |
| Bypassing 403 (40038, beta) | `X-Original-URL: /admin` sent to the site's root got a 200 | The rule reports any 200; a root page that ignores the header answers 200 to any value | The alert through a header (`X-Original-URL`, `X-Rewrite-URL`, `Referer`, or an address header such as `X-Forwarded-For: 127.0.0.1`) when the same request with a value that names nothing (a lookalike path such as `/nqzva`, or `203.0.113.7`) gets the same status and page; alerts from the rule's path variants are not checked |
| NoSQL Injection - MongoDB (40033, beta) | The parameter's name with an operator (`[$ne]`, `[$regex]`, `[$gt]`, `[$eq]`) changed the answer | Any change to a parameter's name changes the answer of an endpoint that reads names strictly, such as an XML parser's error: the operator was not read as one | The alert when the request with the alert's operator and one with an operator MongoDB does not know (`[$nx]`, same value) get the same status and page with the names and values taken out; a server that runs the operator answers the unknown one with an error |
| Vulnerable JS Library (10003) | `moment-2.31.0.min.js` read as version `2.31.0.min`, which compares below 2.31.0 | Retire.js drops a `.min` or `-min` suffix from every version it reads; the ZAP add-on does not, for 19 libraries whose file name patterns do not expect the suffix | The alert when the add-on, asked again with the suffix gone from the file name, finds nothing |

The checks added on 20 December 2026 (the generic phrases of rule 90022, the private ranges, `worker-src` under `'strict-dynamic'`, the header control of rule 40038 and the second true condition of rule 40018) removed 10 of the application benchmark's 18 false positives, with the same 198 bugs found in two runs ([since the second round](app-benchmark.md#since-the-second-round)). The detection corpus gave the same findings and false positives with and without them. So did the OWASP Benchmark's four sections and DVWA, where they dropped nothing. A check for card numbers published for testing was tried and withdrawn: the corpus seeds its cards with such numbers, as a staging site would show its customers' cards, and the check lost all three.

On the corpus the checks removed 12 of the server edition's 16 false positives and lost nothing. Nine new seeded cases, six new decoys and nine new twins test them with variants the old corpus lacked: Node.js, Go and Ruby error pages and a JSON 500; a JSON list of fonts with the wildcard (found) and WOFF2 and legacy font types (not reported); an address in a sentence that has a version word in it (found), a version in a table cell and in JSON (not reported); a download page that redirects when the file is missing but still reads `../` (found) and a page that redirects to another page of its folder (not reported); one page with SQL injection in one field and XPath injection in another (both found, no SQL alert on the XPath field); and a JSZip file named `-min.js` at a vulnerable version (found) and at the fixed one (not reported). Three runs of each package and edition on 10 December 2026, with the new corpus, Firefox 162 and loopback only, gave the same results in every run:

| Package | Edition | Category | Seeded | Found | False positives | Precision | Recall |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| Before (`2937d40`, package `b2045c74`) | Server | Passive | 90 | 89 | 21 | 0.809 | 0.989 |
| Before | Server | Active | 71 | 67 | 6 | 0.918 | 0.944 |
| After (package `230b72d9`) | Server | Passive | 90 | 89 | 4 | 0.957 | 0.989 |
| After | Server | Active | 71 | 67 | 0 | 1.000 | 0.944 |
| Before and after | Browser | Active | 3 | 3 | 0 | 1.000 | 1.000 |
| Before and after | Browser | PTK | 10 | 10 | 1 | 0.909 | 1.000 |

Server scans took 62 to 67 seconds with about 37,300 requests at the site either way. The four false positives left are the cookie poisoning rule on two pages that allow only listed languages, which a passive rule cannot tell from reflection (it would need a request with a value outside the list), and the sensitive URL rule on a `user` parameter, which is in that rule's own list of sensitive names. The browser edition's one is PTK's static analysis, which does not see the allow-list on the redirect. These are left as they are.

The checks were also run live with the real rules on a small site of harder variants, with the checks off and on in one package: all 31 expected outcomes held. Dropped: gzip-encoded and empty 500 pages, a 3 MB generic 500, an Apache listing, a `Font/WOFF` and a `font/woff2; charset=binary` font, a JSON `"version": "10.2.0.1"`, a 301 and an absolute 307 redirect to the value, an XPath error in a JSON 500, `moment-2.31.0.min.js?ver=2` and `jszip-3.8.0-min.js`. Kept: stack traces sent gzipped, in Latin-1, in UTF-16, HTML-escaped, JSON-escaped and after 3 MB of text; a `Parent Directory` that is not a listing; the wildcard on a font sent as `application/octet-stream`; a reflected origin with credentials on a font; an address in a JSON `host` field; an address that is a version in one place and an address in another; a redirect that keeps the value in its query and a page that includes the named file; a 500 that mentions both SQLSTATE and XPath; a vulnerable `moment-2.29.1.min.js`; and a file named as a fixed release whose content is an old one.

The clinic editions in [Site editions for regression checks](#site-editions-for-regression-checks), written separately, were scanned once with each package and Firefox 162 as their CI job does: the practice edition's 19 seeded issues were found by both, and the path traversal guess on the redirect page `/go` (in all three editions) and the private address alert on the lookalike release notes are gone; PTK's alert on `/blog/escaping` remains.

Two real applications were scanned live in the lab, each fresh twice with the same package, checks off and then on (Traditional and Client Spiders, the default active scan policy, eight minutes of active scanning, every alert collected through the API and every dropped alert logged with its reason). OWASP Juice Shop: the checks dropped three alerts, all the wildcard on its `.woff` and `.woff2` icon fonts, and kept its two application errors, two private addresses and two SQL injection alerts; the runs otherwise differed only where the crawl did (225 and 261 URLs). DVWA, signed in at the low security level: nothing was dropped, and the checked rules raised the same 17 application error, 6 SQL injection, 3 CORS, 2 private address, 1 cross-domain and 1 path traversal alerts both ways.

Stock ZAP 2.17.1 and the new package then scanned the extended corpus twice each with the same plan, alternating which went first (`tests/benchmark_wirezap_stock_comparison.py`). Stock found nothing in every run that WireZap missed, and WireZap reported no false positive that stock did not. In the server edition stock found 84 or 85 passive cases with 22 false positives and 60 active cases with 6, against WireZap's 89 with 4 and 67 with none; stock's false positives are the 23 these checks drop plus its HttpOnly alert on the decoy that clears a cookie. The browser edition matched the earlier comparison: stock's DOM XSS rule 8 of 10 with no false positive, PTK 10 with one.

A Retire.js file name read with the suffix can also hide a vulnerable version (`moment-2.18.0.min.js` falls outside an advisory that starts at 2.18.0); a check of raised alerts cannot add that one. [Checks](../zap/src/main/java/org/zaproxy/zap/extension/alert/AlertPrecision.java), [recorded results](benchmarks/alert-precision-2026-12-10.jsonl)

### Larger workloads

A workload is one or more complete copies of the corpus's server edition, each on its own origin with its own state, scanned in one plan: a Traditional Spider job for each copy, the passive scan, one active scan of the corpus's rules over every copy, and the report. While the plan runs, the benchmark samples the resident memory of ZAP's Java process every second, and sends a request through ZAP's proxy every second to a separate origin outside the scan, which measures how quickly ZAP still answers a person's own traffic. Each size ran once on 9 December 2026, with the package `a4274c4a`, ZAP's default settings and loopback only. [Benchmark](../tests/benchmark_wirezap_scale.py), [recorded results](benchmarks/scale-2026-12-09.jsonl)

| Copies | Cases | Seconds | Spider, active scan seconds | Requests at the sites | Requests a second | Peak, mean memory MiB | Proxy latency median, 95th percentile, slowest ms |
| ---: | ---: | ---: | --- | ---: | ---: | --- | --- |
| 1 | 319 | 119 | 1, 105 | 34,653 | 291 | 1,556, 1,430 | 3.1, 8.9, 52 |
| 2 | 638 | 130 | 4, 110 | 72,008 | 555 | 1,685, 1,583 | 3.2, 10.3, 110 |
| 4 | 1,276 | 261 | 20, 222 | 144,837 | 556 | 1,907, 1,824 | 3.0, 10.3, 78 |
| 8 | 2,552 | 598 | 115, 441 | 309,123 | 517 | 1,818, 1,752 | 2.7, 18.0, 186 |

Detection held at every size. Each copy's case pages were all requested, and each copy found the same cases with the same 16 false positives as a single copy, with active recall 0.941.

Two copies took about as long as one, four took twice as long and eight five times. ZAP's active scan works on two hosts at a time by default (`scanner.hostPerScan`), so the copies were scanned in pairs, and from two copies on the scan sent about 520 to 560 requests a second. With eight copies the spider jobs, which run one after another, took 115 seconds, and the passive scan needed 28 more seconds at the end. Memory did not grow with the workload: the peak was 1.5 GiB for one copy and 1.8 GiB for eight. The proxy's median answer stayed near 3 ms at every size, and its 95th percentile rose from 9 to 18 ms with eight copies. No probe failed while the plan ran; the three or four failures in each run came after ZAP began to shut down. To repeat the runs:

```sh
unshare --net -- python3 tests/with_loopback_only.py --inside "$(readlink /proc/self/ns/net)"     python3 tests/benchmark_wirezap_scale.py measure <installation> <firefox> rows.jsonl --copies 1,2,4,8
python3 tests/benchmark_wirezap_scale.py summarize rows.jsonl
```

### Starting active scan work without waiting

ZAP's active scan runs one rule at a time on each host and spreads that rule's nodes over its threads, `scanner.threadPerHost`, two for each processor by default. When every thread was busy, it waited 200 ms before it looked for a free one again, and a host waited 500 ms for a free host thread. A thread that finished sooner stayed idle until the next look, so on a site that answers quickly most rules spent most of their time waiting. WireZap now starts the next node as soon as a thread is free, and still checks at least as often as before whether the scan was stopped. The same change fixed a host that never started: when a scan was given start nodes on more hosts than `scanner.hostPerScan` allows at once, the hosts beyond that were added to the scan but never scanned, and the scan still finished. Scans that core starts through a context, the whole Sites tree or a single node take other paths and were not affected; only a caller that passes start nodes on several hosts was. [Thread pool](../zap/src/main/java/org/parosproxy/paros/common/ThreadPool.java), [recorded results](benchmarks/ascan-dispatch-2026-12-09.jsonl)

On 9 December 2026 two packages scanned the seeded corpus in turn, alternating which went first: A, built from `d221895`, and B, the same package with the changed core JAR. The plan used six threads per host, and a second round used 24, ZAP's default on the 12-core lab machine.

| Workload | Runs each | A active scan seconds | B active scan seconds | A whole run seconds | B whole run seconds | Requests at the site, A and B |
| --- | ---: | --- | --- | --- | --- | --- |
| Server edition | 3 | 105, 106, 106 | 41, 41, 41 | 123, 123, 122 | 59, 57, 57 | 35,171 to 35,568; 34,658 to 35,313 |
| Server edition, 24 threads per host | 2 | 48, 48 | 40, 40 | 66, 65 | 57, 57 | 35,572, 34,657; 34,657, 34,911 |
| Browser edition | 1 | 50 | 49 | 147 | 146 | 897; 899 |
| Four copies of the server edition | 2 | 225, 219 | 95, 95 | 266, 257 | 140, 135 | 147,578, 144,650; 149,400, 148,483 |

Every run of each workload found the same cases, false positives and reclassified findings, and the runs with 24 threads found the same as those with six, and the gate passed B's runs against the recorded baseline with nothing changed. ZAP ran the rules in the same order in every paired run. The rules that send a fixed number of requests sent exactly as many in A and B, such as 9,093 for the backup file rule, and the others varied by about 3% in both packages alike. Each rule that works through many nodes took a fraction of its time: the CORS rule 0.65 seconds instead of 13.6, the backup file rule 1.9 instead of 11.9, path traversal 0.7 instead of 4.8 and SQL injection 0.9 instead of 4.6. Most of B's 41 seconds is the time-based command injection rule (32 seconds), whose payloads make the blind page sleep. In the browser edition PTK's crawl takes most of the active scan, so B saved one second there. The more threads a scan has, the smaller the share the old wait left idle: with 24 threads A already took 48 seconds, and B, at 40, was at the same floor as with six.

B sends the same requests in less time, so it puts more load on the site: about 850 requests a second instead of 330 on the server edition. To scan a fragile site more gently, lower `scanner.threadPerHost` or add a network rate limit rule, as [Load on the site and sites that throttle the scan](#load-on-the-site-and-sites-that-throttle-the-scan) shows. While four copies were scanned, a request of the person's own through ZAP's proxy took a median of 3.7 to 3.9 ms instead of 2.9, and 19 to 22 ms instead of 11 to 13 at the 95th percentile, and no probe failed during a scan. Unit tests cover waking a waiting caller when a task ends, the timeout, the pool's interrupt, a caller's interrupt and a failing task, and a scan with more start hosts than host threads; undoing each part of the change failed a test. The full core suite (3,272 tests, 7 skipped) passed in the lab except one test that cannot pass there: it expects a file to be unreadable, and the lab runs as root.

### Load on the site and sites that throttle the scan

Starting work at once does not open more connections. In both packages the site never handled more requests at once than the scan's threads per host, plus one. What changes is how much of the time the threads are busy. On 10 December 2026 a daemon scanned the corpus's server edition with each package, and the site counted the requests it received in the same 30 seconds of the active scan. [Recorded results](benchmarks/ascan-load-2026-12-10.jsonl)

| Site answers in | Threads per host | A requests a second, mean and busiest second | B requests a second, mean and busiest second | Most requests at once, A and B |
| --- | ---: | --- | --- | --- |
| No time | 6 | 260, 520 | 888, 4,277 | 6, 7 |
| No time | 24 | 963, 2,600 | 878, 4,237 | 24, 24 |
| 50 ms | 6 | 100, 118 | 115, 121 | 7, 7 |
| 50 ms | 24 | 269, 478 | 288, 480 | 25, 25 |

On a site that answers at once, B's busiest seconds are much busier, because rules that send many quick requests finish in moments instead of seconds. When each answer takes 50 ms, both packages' threads spend most of their time waiting for the site, and B sends 7 to 15% more requests a second. Whole runs on that site took 339 to 344 seconds of active scanning with B instead of 405 to 408 with A, two runs each, and found the same cases and false positives. With one thread per host, B took 174 seconds on the instant site and also found the same.

To cap the rate, add a network rate limit rule. ZAP's network add-on applies it to every request ZAP sends except update checks and spaces them out, so the cap holds however many threads the scan has. The packaged scans pass these options through `-z`:

```
-config network.ratelimit.rules.rule(0).description=site-cap
-config network.ratelimit.rules.rule(0).matchStr=example.com
-config network.ratelimit.rules.rule(0).regex=false
-config network.ratelimit.rules.rule(0).reqsPerSec=100
-config network.ratelimit.rules.rule(0).groupBy=HOST
-config network.ratelimit.rules.rule(0).enabled=true
```

A rule of 100 a second for the corpus host held both packages, with 6 and with 24 threads, to 2,974 or 2,975 requests in the 30 seconds, never more than 100 in a second and one request at a time. `scanner.delayInMs`, the older delay before each thread's request, is deprecated upstream in favour of these rules.

Many sites throttle a scanner themselves and answer `429 Too Many Requests` once it goes over their limit. ZAP's HTTP client stopped retrying 429 and 503 responses after a long `Retry-After` made scans look stuck ([zaproxy/zaproxy#8627](https://github.com/zaproxy/zaproxy/issues/8627)), so a scan rule gets the refusal instead of the page, and a refusal partway through a rule's comparison can look like a finding ([zaproxy/zaproxy#8652](https://github.com/zaproxy/zaproxy/issues/8652)). To measure this, the corpus answered 429 with `Retry-After: 1` once the active scan went over 300 requests a second, from a bucket of 30. Only requests that ZAP marked as active scan requests counted, so the crawl was the same in every run. Each setting ran once with six threads unless the table says otherwise.

| Scheduler and setting | Whole run seconds | Refusals | Cases found of 147 | False positives (16 without a limit) |
| --- | ---: | --- | ---: | ---: |
| B, no back-off | 57 | 31,235 of 33,476 requests | 103 | 66 |
| A, no back-off | 123 | 20,227 of 33,408 | 132 | 48 |
| B, waiting only | 1,074 | 4,562 | 147 | 16 |
| B, waiting only, no `Retry-After` | 1,217, at the scan's time limit | 521 | 91 | 14 |
| `0ebf1dc` | 194 | 16 | 147 | 16 |
| `0ebf1dc`, no `Retry-After` | 197 | 16 | 147 | 16 |
| `0ebf1dc`, 100 a second from a bucket of 10 | 479 | 36 | 147 | 16 |
| `0ebf1dc`, 24 threads | 195 | 32 | 147 | 16 |
| B, no back-off, 24 threads | 55 | 31,647 of 33,712 | 105 | 62 |

Without a limit, `0ebf1dc` took 59 seconds and found the same as the baseline. The old scheduler lost to a throttling site as well, only less: most of the new false positives in both are path traversal alerts raised on refused requests.

The first version of the back-off (`0ebf1dc`, the rows above) made every thread scanning the host wait as long as the site asked, at most 30 seconds (`wirezap.ascan.backoff.maxSeconds`), sent the refused request once more, and from the first refusal paced the host's requests, spaced evenly, at half the rate it was sending at. It halved the pace at most once a second while the site kept refusing and raised it by a twentieth each second the site did not, the additive increase and multiplicative decrease of TCP congestion control. Waiting alone was not enough: after each wait every thread sent at once, the site's allowance was gone within milliseconds, and the scan averaged 36 requests a second against a limit of 300. Netflix's concurrency-limits library recommends a limit driven by refusals for clients, and only refusals slow the pace down, never slow answers, because time-based scan rules make the site answer slowly on purpose. Evenly spaced requests also do for one scan's threads what random jitter does for many independent clients ([Exponential Backoff and Jitter](https://aws.amazon.com/blogs/architecture/exponential-backoff-and-jitter/)).

A review of that version raised six problems, and the back-off now handles each:

- **Sending a refused POST again.** A site can act on a request before it refuses it, so sending it again can repeat an operation. RFC 9110 (section 9.2.2) lets a client repeat a request on its own only when the method is idempotent. WireZap now sends a refused request again only for GET, HEAD, OPTIONS and TRACE, which change nothing on the server. The first version sent 2 refused POSTs a second time in the run above, and 4 when the site asked for a long wait; the new one sent none.
- **Long `Retry-After` values.** The 30-second cap made the scan resume before the time the site gave. The scan now never sends before that time. A thread waits as long as the whole site asks, up to `wirezap.ascan.backoff.maxSeconds`, now 300 by default. If the site asks for longer, the scan of that host stops, its unfinished rules are skipped with the reason, and the assessment is incomplete. Without `Retry-After` WireZap takes the time from the `RateLimit` field of the IETF draft, `RateLimit-Reset`, `X-RateLimit-Reset` or `X-Rate-Limit-Reset`; with no time at all it guesses one second, doubling, and only its own guesses are capped.
- **A limit on one route.** Many sites limit only sign-in or password reset. The first version made the whole host wait for any refusal. A refusal now holds back only requests to the same path, whatever their method, because rate limiters limit a path and scan rules send it with other methods. A thread waits up to a second for such a route. A route held back for longer gives its requests no answer until its time comes, so the threads go on to the rest of the site. On real applications the first form of this, keyed by method and path with a 10-second wait, still lost time: Juice Shop's password reset (100 requests in 5 minutes) was refused for POST and GET, which counted as two routes, and with one more refusal elsewhere the whole host waited 286 seconds; on WordPress the comment form's flood check (429 without `Retry-After`) kept threads queued on that one route at about a request a second, so an 8-minute scan reached 80% and 31% in two runs, against 100% without the back-off and 11% with the first version. With routes keyed by path and a one-second wait, two WordPress runs finished the same 8-minute scan (100%, 39 rules alerting, 160 and 162 High alerts, against 39 and 164 without the back-off), the site saw 88 and 111 refusals instead of 1,314, and the comment form's attacks went unanswered and were reported. Juice Shop's run held back only the reset-password path, with no wait for the whole host, and raised exactly the alerts of the run without the back-off. Rules log a warning, often with a stack trace, for each request that got no answer (about 2,200 lines in a WordPress run); the results are unaffected. Once refusals come from three different routes within 10 seconds, the limit is taken to cover the whole site: every thread waits and the host's requests are paced as before.
- **Several scans of one host.** The holds, the pace and the slow start belong to the site (`scheme://host:port`), shared by every scan of it in the same ZAP, and kept for five minutes after the last request. A scan whose maximum wait is shorter than the site's current wait stops rather than send early.
- **The first burst.** Pacing used to start only after the first refusal. Each host now starts at `wirezap.ascan.backoff.startRate` requests a second, 50 by default, and the pace doubles every half second until the site throttles the scan or the pace passes 10,000 a second, when pacing ends. This is TCP's slow start. `startRate=0` starts at full speed.
- **Requests with no real answer.** A request that was refused again, not sent again or held back now fails in the rule as a failed request would, so the rule never judges a refusal page. It is counted against its rule (`stats.ascan.backoff.unanswered.<rule ID>`). The full and API scans print such a rule as `INCOMPLETE`, not `PASS`, warn with `WZ-TARGET` and end with an `ASSESSMENT: INCOMPLETE` line. The spider time limits and a partial PTK run feed the same verdict. The exit status is unchanged.

Waits happen before the request is sent. ZAP's HTTP sender times only the exchange itself (`setTimeSentMillis` and `setTimeElapsedMillis` in the network add-on's sender), and every time-based rule in the bundled scan rule add-ons reads that time (`getTimeElapsedMillis`) rather than a clock of its own, so waits, pacing and the network add-on's rate limit do not change what those rules measure. A unit test checks that a request sent again after a two-second wait keeps the sender's time. A 503 without `Retry-After` is more often an error than a request to slow down, so it is left to the rule. The back-off covers the active scan; a network rate limit rule also covers the spiders. `-config wirezap.ascan.backoff.enabled=false` turns it off. 90 unit tests cover the holds, routes, the whole site, the waits, quota headers, the pace, the slow start, the shared state, stopping and the rule's send path. [Back-off](../zap/src/main/java/org/parosproxy/paros/core/scanner/ThrottleBackOff.java), [warnings and verdict](error-codes.md#warnings-with-category-codes)

The corpus was scanned again on 10 December 2026 with `0ebf1dc` and with the new back-off, one run each, six threads. A run with one route limited allowed 5 active scan requests a minute to `/sqli/string` and answered the rest with 429 and the seconds left in the minute. A run with a long wait answered 429 with `Retry-After: 600` above 300 requests a second. Early sends are requests that arrived more than 50 ms after the site had told the scan to wait. [Recorded results](benchmarks/ascan-throttle-2026-12-10.jsonl)

| Site | Back-off | Whole run seconds | Cases found of 147 | False positives | Refusals | Early sends | POSTs sent again |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| No limit | `0ebf1dc` | 63 | 147 | 16 | 0 | 0 | 0 |
| No limit | New | 65 | 147 | 16 | 0 | 0 | 0 |
| 300 a second | `0ebf1dc` | 199 | 147 | 16 | 16 | 2 | 2 |
| 300 a second | New | 195 | 147 | 15 | 14 | 1 | 0 |
| 300 a second, no `Retry-After` | New | 196 | 146 | 16 | 15 | 1 | 0 |
| One route, 5 a minute | `0ebf1dc` | 1,175 | 147 | 16 | 32 | 13 | 0 |
| One route, 5 a minute | New | 66 | 146 | 16 | 1 | 0 | 0 |
| `Retry-After: 600` | `0ebf1dc` | 504 | 147 | 16 | 15 | 33,892 | 4 |
| `Retry-After: 600` | New | 21, host stopped | 85 | 12 | 4 | 0 | 0 |

The slow start cost 2 seconds on the site without a limit and cut the first second from 1,807 requests to 98 and the second from 1,962 to 482. With one route limited, the first version found the route's SQL injection only by making the whole host wait 30 seconds at a time, 18 times as long, and sent 13 requests before the site allowed. The new back-off scanned the rest of the site at full speed and reported the route's rules as incomplete. With a 600-second wait the first version found everything only by ignoring the site and resuming after 30 seconds; the new back-off stopped and said the assessment was incomplete. Without `Retry-After` one refused POST was not sent again, so its SQL injection case was missed, and its rule was reported as incomplete rather than passed. These are the costs of never repeating a POST and never sending early. Each such loss is named in the verdict.

Two active scans of the same corpus host at once, through ZAP's API with six threads each, behind the limit of 300 a second: with `0ebf1dc` each scan kept its own pace, the site refused 81 requests and the pair took 585 seconds. With the shared pace it refused 54 and took 704 seconds; one scan raised 722 alerts instead of 723 because 17 refused POSTs were not sent again, and the rules concerned were counted as unanswered. The shared pace trades about a fifth of the time for a third fewer refusals.

The full scan was also run live against the corpus with one route limited to 5 requests a minute. It listed as `INCOMPLETE` the 26 rules that raised no alert but sent requests to that route that got no answer, warned with `WZ-TARGET` and ended with `ASSESSMENT: INCOMPLETE - the site gave no real answer to 202 active scan request(s) of 42 rule(s).` 11 deliberate changes to the new behaviour, from sending a POST again to losing the skip reason, each failed a test.

### Stopping, exiting and other checks of the active scan

Stopping a scan interrupts its threads. With `scanner.delayInMs` set, the delay before each request swallowed that interrupt, so each thread sent one more request after the scan stopped; it now keeps the interrupt and sends nothing. A later check found that rules still sent requests while a scan was paused, and after a stop: the time-based command injection rule sent 12 requests 10 to 27 seconds after a scan was stopped while paused, and up to 4 during a pause. ZAP checked for a pause only between a rule's variants, and never before a request. Each active scan request now waits out a pause and is not sent once the scan has stopped. A rule skipped because the scan hit its own time limit also lost the reason, because ZAP recorded a rule as skipped only while the scan had not stopped; it now shows "exceeded max scan time", or the site's long wait, in the scan progress. On a site that took 20 ms per answer, pausing a scan stopped its requests within 0.11 to 0.45 seconds in both packages, none arrived after 1.5 seconds, and resuming started them again. A stop was reported at once, with the last request 0.02 to 0.03 seconds later. Each package ran twice.

A live daemon was given start nodes on three corpus hosts through ZAP's API, with ZAP's two host threads. A scanned two of the hosts (49 requests each, none to the third) and reported the scan finished; B scanned all three.

A full scan of the corpus started 25,909 threads, one for each rule and node. In the lab, starting and finishing a thread took about 220 µs, against 60 µs for a task on a reused thread. Persistent threads would save about 4 seconds of thread time in a 60-second scan, around 1%. Virtual threads make a thread per task cheap, but they need Java 21 and stall inside `synchronized` blocks, which the pool and the network add-on's rate limiter both use. So the pool stays as it is.

Every ZAP exit took 5.2 seconds from the end of the plan to termination, three runs. Netty's graceful shutdown waits for a two-second quiet period. With the network add-on's own Netty, each event loop group took 2.0 seconds to shut down, and none with a zero quiet period. The network add-on, version 0.33.0 and in upstream main, shuts its groups down with the default quiet period. That is upstream code that WireZap does not build, and how much of the 5.2 seconds it accounts for inside ZAP was not measured.

The full scan's script polls the spider and the active scan every 5 seconds. After a spider that finished in 0.6 seconds, the script carried on 5.0 seconds after starting it, and after the active scan it carried on 0.2 to 4.3 seconds late, three runs each. Polling every half second cut both delays to under half a second. The scripts are upstream code with tests that count each wait, and the saving is a few seconds a scan, so they are unchanged.

With the guestbook showing only its last 50 posts, as it did before `3129056`, all 12 alternating runs of A and B found its stored XSS. In each run the persistent XSS spider rule ran right after the prime rule, with no post between them. The miss logged earlier needed other rules between the two, and no run reproduced that order. The report review GUI tests passed five times in a row in the lab after `36c71ef`.

### Rules whose shared state is not safe for concurrent use

Two groups of bundled rules keep state that is not safe to use from several scan threads at once. Both groups are pinned upstream add-ons, so WireZap keeps the rules of each group apart instead of patching them (`SharedStateRules`, in the core scanner, since 20 December 2026):

- **The persistent XSS rules.** The prime rule (40016) and the spider rule (40017) write to static `HashMap`s and a plain counter in commonlib's `SourceSinkUtils`. The persistent XSS rule (40014) and the server side template injection rule (90035) read them. A race between writers loses a stored value, and a read during a write can miss one. Stored XSS detections then came and went between runs: 3 of 6 in one CI run against 6 of 6 locally. Writers now never run together, and a reader waits for a writer and runs alongside other readers.
- **The rules that register out-of-band payloads.** Log4Shell (40043), Text4Shell (40047), SSRF (40046), out-of-band XSS (40031), XXE (90023) and blind template injection (90036) store each payload in the OAST add-on's database (JDO over HSQLDB, in `db/permanent`). Concurrent inserts and lookups fail with "transaction rollback: serialization failure". A payload is then never stored, or a callback that arrives is not matched, and the alert is lost. These rules now run one at a time.

A rule waits for its turn in steps of 100 ms and gives up when the scan is stopped; other rules keep running meanwhile. On the application benchmark four rounds of two builds with the guard all found the 6 stored XSS bugs, the 8 SSRF bugs and both blind XXE bugs, and logged no serialization failure. The previous build logged 12 and 18, and ZAP 2.17.1 logged 5 in each of its rounds. The scans took 152 to 169 seconds, against 152 to 158 before. [Guard](../zap/src/main/java/org/parosproxy/paros/core/scanner/SharedStateRules.java)

### Requests that destroy state, scanned last

DVWA's guestbook form has two submit buttons, Sign Guestbook and Clear Guestbook, and DVWA empties the guestbook table for any request that carries the Clear button's field, `btnClear`. The Traditional Spider submits a form once for each of its submit buttons, so after a crawl the Sites tree holds both requests, and the active scan replays both with every rule. ZAP finds stored XSS with three rules in a row: the prime rule (40016) sends a unique value in each parameter of each request, the spider rule (40017) requests every page again and notes where those values show up, and the attack rule (40014) attacks only the parameters whose values showed up. Each replay of the Clear request empties the table, so whether the primed values live until the spider rule reads the guestbook depends on which request the prime rule sent last. Reordering one rule's requests cannot fix that: with the Clear request first, the spider rule's own replay of it empties the table before it reads the page; with it last, the prime rule's empties it after priming.

A probe on 11 December 2026 crawled a fresh DVWA as admin with the Traditional Spider, as the [DVWA comparison](#stock-zap-and-wirezap-on-dvwa) does, scanned with only the three rules (4 threads), and read the guestbook table every half second. Stock ZAP primed the two requests one after the other when its dispatcher happened to wait between them; WireZap, which starts work as soon as a thread is free (see [Starting active scan work without waiting](#starting-active-scan-work-without-waiting)), primed them at the same time, and a Clear prime always landed after the stored ones. [Recorded runs](benchmarks/dvwa-stored-xss-2026-12-11.jsonl)

| Product | Runs | Stored XSS found | Runs that left primed values in the table |
| --- | ---: | --- | --- |
| WireZap (`d7711bd` package) | 5 | 0 | 0 |
| Stock ZAP 2.17.1 | 5 | 2 | 3: those that primed all the Clear requests first (in one the attack rule's own Clear replays raced its reads) |
| Either, with the crawl's Clear request deleted before the scan | 4 (WireZap 3, stock 1) | 4 | 4 |
| WireZap with the new order (core JAR `04e04312`) | 5 | 5 | 5 |
| The same package with the order turned off | 3 | 0 | 0 |

WireZap now leaves the requests that destroy state until every rule has scanned the rest of the host, then has every rule that ran scan them, in the same order and one rule at a time as before. A request destroys state when the Adaptive Spider's risk classifier judges it destructive (deleting, clearing, trashing, resetting), a sign-out or a change of the user's credentials. The scan has no page around a recorded request, so the classifier judges a `GET` by its URL, as it judges a URL other spiders found (a path that ends in an action verb counts as that action); a `DELETE` as destructive; and a form-encoded body as a form whose fields are all text, each short value tried as the button that sent it, so `btnClear=Clear Guestbook` is a Clear button. Values longer than a button's label (more than 4 words or 40 characters) are text someone typed and are not read, so a comment that asks to delete something does not make its request destructive. Other bodies, such as JSON, are judged by their URL alone. On DVWA two requests were left until last: the Clear request and the CAPTCHA page's password change (`password_new`, `password_conf`, `Change`), which a rule replaying it could use to change the admin's password in the middle of a scan where the CAPTCHA is configured.

Nothing is left out: a request judged wrongly is only scanned later. The scan reports 99% until every rule has scanned the requests left until last, so scripts that wait for 100% and Automation Framework plans wait for them too. A scan that stops, or reaches its time limit, before then logs a warning and counts them in `stats.wirezap.ascan.stateDestroyingLast.notScanned`; `stats.wirezap.ascan.stateDestroyingLast` counts the requests left until last, and the scan's log says how many there are when it starts. `-config wirezap.ascan.stateDestroyingLast=false` scans in the recorded order. Unit tests cover the classifier on recorded requests (24) and the order, progress, stops, skipped rules and host rules (10); undoing each part of the change, 27 deliberate faults, failed a test. [Classifier adapter](../zap/src/main/java/org/parosproxy/paros/core/scanner/StateDestroyingRequests.java), [scan order](../zap/src/main/java/org/parosproxy/paros/core/scanner/HostProcess.java)

The package with the new order then scanned DVWA five times the [DVWA comparison](#stock-zap-and-wirezap-on-dvwa)'s way (the Traditional Spider, the default policy, 4 threads, a 15-minute cap), with the order on and turned off in turn. [Recorded results](benchmarks/dvwa-scan-last-2026-12-11.jsonl)

| Run | Order | Modules found | Stored XSS | Alerts | Scan requests | Scan seconds | Answered with the sign-in page |
| ---: | --- | --- | --- | ---: | ---: | ---: | ---: |
| 1 | State-destroying last | 7 of 7 | 2 alerts | 835 | 12,488 | 488 | 0 |
| 2 | Recorded | 7 of 7 | none | 823 | 12,349 | 457 | 0 |
| 3 | State-destroying last | 7 of 7 | 2 alerts | 822 | 12,501 | 493 | 0 |
| 4 | Recorded | 7 of 7 | none | 831 | 12,380 | 456 | 0 |
| 5 | State-destroying last | 7 of 7 | 2 alerts | 824 | 12,472 | 491 | 0 |

- **Stored XSS in every run with the new order, in none without it.** The spider rule (40017) then sent 175 requests instead of 63 and the attack rule 16 instead of none, as in stock's two runs that found it.
- **One alert names the wrong parameter.** With the order on, the reflected XSS rule (40012) also reported the guestbook's Sign button (`btnSign`), 7 reflected XSS alerts instead of 6 in every run; a run of that rule alone showed the extra alert is the only difference. The rule sends the same payload into every parameter, so once its attack on a field has stored the payload in the guestbook, the answer to its attack on the button shows it too. The old order hid this only because a Clear replay happened to empty the table in between. ZAP reports the same on any form that stores and shows what it receives; the page is vulnerable, but not through that parameter.
- **About 33 seconds longer.** The rules' own times added up to no more than before (439 seconds against 455), but the last pass, where each of 77 rules scans the two requests in turn, kept only two of the four threads busy. That is about 7% of the scan here; a site with more requests left until last would see more.
- **Nothing else moved beyond the usual run-to-run differences.** The guestbook's SQL injection false positive came up in one run with the recorded order and none with the new one; time-based command injection on pages that run no command came up on 1 or 2 pages in either order, as in the earlier rounds (see the [DVWA comparison](#stock-zap-and-wirezap-on-dvwa)). The two rules that need an OAST service skipped in every run, as before.

### OWASP Benchmark

The seeded corpus is ours, so it can only show what we thought to seed. The [OWASP Benchmark](https://owasp.org/www-project-benchmark/) 1.2 is an outside answer key: 2,740 Java servlets, each with a recorded answer to whether it is vulnerable (`expectedresults-1.2.csv`, commit `00bcf970`), and the score is the true positive rate minus the false positive rate. ZAP publishes a daily scan of it. `tests/benchmark_wirezap_owasp_benchmark.py` scans one section the way that scan does (only the section's rules, at medium strength and threshold, 4 threads, `scanner.injectable=15` and headers scanned on every request) and scores each test by whether an alert of those rules names its servlet. It seeds the scan in one of two ways: `spider`, ZAP's way, a Traditional Spider crawl of the section's index; or `requests`, each test's own inputs as the Benchmark's crawler file lists them (`data/benchmark-crawler-http.xml`), so that each test is scanned with every input it reads, including the headers its page adds with JavaScript, which the spider does not see.

**The base package matches ZAP's published results.** Crawled ZAP's way, the package at `88be5ec` found 68 of 126 command injection cases (ZAP: 68), 188 of 272 SQL injection cases (ZAP: 190), 186 of 246 reflected XSS cases (ZAP: 186) and none of 133 path traversal cases (ZAP: none), with 3 SQL injection false positives and no others.

**ZAP's published path traversal score is an artefact.** 43 of the vulnerable path traversal servlets open the named file for writing. When the rule sends a path to `/etc/passwd` to one of them, the servlet empties the container's `/etc/passwd`, and every later test that reads that file (the other path traversal cases, and the command injection payloads that `cat` it) finds nothing. ZAP's scans share one container across sections, as did our first round. Every round below uses a fresh container for each section with `/etc/passwd` mounted read-only, and records that with `--setup`. Even then, only 30 of the 133 vulnerable cases print the file they read; 60 only report whether it exists and 43 write to it, which no rule that reads responses can see.

**What the base package missed, by where the test reads its input.** Seeded with each test's inputs, with the file protected, it found 100 of 126 command injection cases: all of those that read a query or form value, a header or the query string, and none of the 11 that read a cookie or the 15 that read a parameter's name. Parameter names were a gap in the other sections too:

- **Parameter names.** Servlets that take their input from `getParameterNames()` read the parameter's name, and ZAP never attacks names. The request has been open upstream since 2012 ([zaproxy#343](https://github.com/zaproxy/zaproxy/issues/343)); the maintainers agreed it belongs in the core, and only a community script does it.
- **Cookie values.** ZAP sends a cookie attack raw unless `scanner.encodeCookieValues` is set. A payload with `;` arrives as two cookies, the attack cut at the `;` (RFC 6265 does not allow `;` in a cookie value); `curl` against the Benchmark showed the same payload URL-encoded reaching the command.

**Three changes.**

- **Cookie values a cookie cannot carry are percent-encoded.** An attack value with `;` or a control character goes percent-encoded (RFC 3986: unreserved characters kept, everything else `%XX` of its UTF-8 bytes, so a space is `%20` and `+` is `%2B`); any other value goes raw, as before, because many applications do not decode cookies. `scanner.encodeCookieValues` still URL-encodes every value. [VariantCookie](../zap/src/main/java/org/parosproxy/paros/core/scanner/VariantCookie.java)
- **Parameter names are attacked.** A new injection point puts the attack in a query or form parameter's name and keeps its value; an alert raised there says so in its other information. Attacking every name adds about 40% to a scan's requests, so by default a name is attacked only after a probe: the parameter renamed to a random token, attacked when the token comes back in the response, when a second token changes the status or body, or when a third token with ``'"<>;|`$(`` added does. Each request's verdict is kept for the scan and shared by every rule, and a probe that fails counts as a yes. `-config wirezap.ascan.paramNames=all` attacks every name and `off` none; `stats.wirezap.ascan.paramNames.probed` and `.attacked` count them. It follows the scan's query and form targets. [Names injection point](../zap/src/main/java/org/parosproxy/paros/core/scanner/VariantParameterNames.java), [probes](../zap/src/main/java/org/parosproxy/paros/core/scanner/ParameterNameProbes.java)
- **SQL injection's boolean alerts are checked again.** See the next part.

**Each change on its own, seeded with each test's inputs, file protected, one fresh container per section.** These rounds came before the SQL injection check described below; requests are those the section's rules sent.

| Section | Base: found, false positives | Cookie change only | Names after a probe (default) | Every name | Requests: base, default, every name |
| --- | --- | --- | --- | --- | --- |
| Command injection (126) | 100, 0 | 107, 0 | 118, 0 | 122, 0 | 19,753; 20,997 (+6%); 27,511 (+39%) |
| SQL injection (272) | 239, 1 | 239, 1 | 272, 3 | 272, 2 | 137,246; 141,821 (+3%); 191,271 (+39%) |
| Reflected XSS (246) | 186, 0 | 186, 0 | 218, 0 | 218, 0 | 10,151; 12,862 (+27%); 14,544 (+43%) |
| Path traversal (133) | 22, 0 | 22, 0 | 24, 0 | 26, 0 | 17,920; 19,244 (+7%); 24,042 (+34%) |

The probe attacked 15 of 427 names in the command injection section, 43 of 888 in SQL injection, 37 of 895 in XSS and 9 of 411 in path traversal. It gave up four command injection cases and two path traversal cases that every name found: the command injection servlets pass the name to a command as an environment variable, and the path traversal ones open a file by that name and show nothing when it does not exist, so a random name changes nothing in the response.

**Results of the final package.** One round of each seeding with a fresh container per section and the file protected (SQL injection seeded with each test's inputs: three rounds, the same each time). Each cell gives the tests found and the false positives; the score is the mean of the four sections' scores, and requests are those the sections' rules sent, added up.

| Section (vulnerable tests) | ZAP's published scan | Base, crawled | Final, crawled | Base, each test's inputs | Final, each test's inputs |
| --- | --- | --- | --- | --- | --- |
| Command injection (126) | 68 | 68, 0 | 75, 0 | 100, 0 | 118, 0 |
| SQL injection (272) | 190, 3 | 190, 5 | 187, 0 | 239, 1 | 272, 0 |
| Reflected XSS (246) | 186 | 186, 0 | 186, 0 | 186, 0 | 218, 0 |
| Path traversal (133) | 0 | 18, 0 | 18, 0 | 22, 0 | 24, 0 |
| Score | | 0.527 | 0.544 | 0.647 | 0.751 |
| Requests | | 282,044 | 293,539 (+4%) | 185,070 | 195,113 (+5%) |

Crawled, the gain is small because the spider's requests lack inputs that the test pages add with JavaScript, so neither package can attack them. Three crawled SQL injection tests that the base package reported are not reported now, and none of them could be reached through the crawled request: `01209` reads a header that the page's JavaScript sets, and `00603` and `01473` read a parameter's name, which the base package never attacks, and the crawled form names the field differently (only the page's JavaScript gives it the name the servlet looks for). The base package's alerts on them came from the changing rows described next, on tests that happen to be vulnerable; seeded with each test's inputs, which carry what they read, the final package finds all three.

**SQL injection's false positives come from the page changing under the rule.** Across rounds the false positives moved between safe cases (`00772`, `00838`, `00938`, `01818`, `02366`, `02450`, `02544`, `02728`, `02739`), all from the SQL injection rule (40018), and every one whose alert was recorded came from its boolean check. Those servlets put a constant in the query, not the parameter, and print the rows it returns; other tests change the table while the scan runs. The boolean check compares its attack with an answer to the original value that it got earlier: `OR 1=1` showed more rows than the original had, or `AND 1=2` fewer, because the table had changed in between. WireZap now checks such an alert where it is raised: it sends the original request again, and right after it the request with the alert's attack (for more rows) or with the rule's `AND 1=2` value (for fewer). When both get the same page, with the values and their HTML escapes taken out, the parameter does not change what the page shows and the alert is dropped. Both requests have their anti-CSRF tokens refreshed as the rule's had, and the original must still get the kind of page it got before the scan (the same status and title), so a sign-in page after the session ended, a stale-token error or a block page keeps the alert. It covers only the boolean check's alerts, recognised by the rule's own messages; any other alert is kept. `-config wirezap.alerts.precision=false` turns it off with the other checks. [Check](../zap/src/main/java/org/zaproxy/zap/extension/alert/AlertPrecision.java)

The first version sent the request the rule attaches to the alert instead of one with the attack. When `AND 1=2` gives the original page and `OR 1=1` does not, the rule reports the `OR 1=1` attack but attaches its `AND 1=1` request, which gets the original page too, so that version dropped DVWA's blind SQL injection in a full scan. A scan of that page with only the SQL injection rule showed the sequence: the original value `ZAP` answered 404 (no such user), `ZAP' OR '1'='1' -- ` answered 200, and the check sent `ZAP' AND '1'='1' -- ` (404). The check now sends the attack itself, and the same scan keeps the alert; a unit test reproduces the case.

| Package | Rounds | Found (of 272) | False positives in each round | Alerts the check dropped |
| --- | ---: | --- | --- | --- |
| Check off (`-config wirezap.alerts.precision=false`) | 3 | 272 in each | 3, 1, 2 | |
| Final package | 3 | 272 in each | 0, 0, 0 | 5, 2, 6 |

Seeded by the crawl, the final package dropped 8 alerts and kept no false positive, against 3 and 5 in the base package's two crawled rounds.

**The seeded corpus and DVWA.** The corpus's server edition, scanned as its CI gate does, gave the recorded baseline's results in three runs of the final package: 89 passive and 67 active seeded issues found with 4 false positives, as recorded, with 0.9% more requests than the base package (37,885 against 37,559 on average). One of the twelve corpus runs of packages with names on, the first, missed the stored XSS guestbook case, which the base package found in its four runs; it did not come back in the eleven runs after it. DVWA was crawled and scanned as in the [DVWA comparison](#stock-zap-and-wirezap-on-dvwa), with names probed and off in turn, twice each: every run found all seven graded modules, blind SQL injection included, nothing was dropped and no request was answered with the sign-in page. The probe tried 23 names and attacked 2. DVWA scans in this lab run about half as fast as in the container that the earlier DVWA rounds used, so all four reached the 15-minute cap with 42 rules unfinished; in that time the scans with names probed sent 6,010 and 6,031 requests and raised 467 and 464 alerts, and those with names off 5,548 and 5,502 requests and 461 and 464 alerts. The base package did the same here (5,554 requests, 42 rules unfinished), and so did `c4d1d23`, the commit those rounds measured (5,143 requests, 47 rules unfinished, with the deliberate-fault tests running on other cores): the lab, not the change, sets the pace.

**What was left on 12 December 2026, seeded with each test's inputs** (the XSS cases and half of the path traversal cases have been found since: see [the next section](#values-with-a-dropped-last-character-and-files-that-only-exist)). Command injection: 8. Seven servlets put the input in a command's environment rather than its arguments (3 by cookie, 4 by name, which the probe skips), and one runs a cookie's value as the whole command line without a shell, which none of the rule's payloads survives. XSS: 28, every one a servlet that drops the value's last character or replaces it with `Z` before writing it, while the rule looks for its whole payload. Path traversal: 24 of the 30 cases that show the file they read; of the other 6, four read a header's name, which no rule attacks, and two a parameter's name the probe skips. The other 103 vulnerable cases never show the file, only whether it exists or what was written to it, which a rule could test by comparing a file that exists with one that does not; that is not done here. SQL injection: none.

Unit tests cover the names injection point, the probes, the rule's use of them, the alert note, the scan's variant list, the cookie encoding and the SQL injection check. Undoing each part of the change, 45 deliberate faults, failed a test; the first run left two uncaught (an unanswered recorded request judged as a page, and the original value not taken out of the pages), and the tests added for them catch both. [Harness](../tests/benchmark_wirezap_owasp_benchmark.py), [recorded results](benchmarks/owasp-benchmark-2026-12-12.jsonl)

**In CI.** Since 12 December 2026 Java CI's `owasp-benchmark` job scans the four sections on every push and pull request, seeded with each test's inputs, as the last column above. It pulls the Benchmark 1.2 image by digest, copies out the answer key, the test inputs and `/etc/passwd`, and for each section starts a fresh container with no network (`--network none`) and that file mounted read-only; ZAP joins the container's network namespace, so the scan reaches the Benchmark on loopback and nothing else. The Benchmark builds itself on start, offline, in about a minute. `tests/check_wirezap_owasp_benchmark_gate.py` then compares the results with `tests/fixtures/owasp-benchmark-baseline.json`: a run regresses when it misses a vulnerable test every recorded run found, does not complete, reports a safe test no recorded round reported, or reports more false positives than any recorded round. The recorded rounds are the two below and, for the false positives, the earlier rounds of this section, however they were seeded (which safe cases the boolean check trips on depends on the tests, not the seeding; how many one run may report is taken from rounds seeded the same way): command injection, XSS and path traversal never had one, so they allow none; SQL injection allows its nine moving cases (above), at most three at once. The fourth CI run reported `00938` and `01818` together, which the first version of the gate, built from the two lab rounds alone, called a regression, and a later one `02544`, recorded before only in a round seeded by the spider. The baseline is two lab rounds of the package of that commit, run the same way: 118, 272, 218 and 24 found, with SQL injection's `00838` reported in one round and nothing else, scores 0.9365, 0.9957 and 1.0, 0.8862 and 0.1805, the same as the final package above. [Rows](benchmarks/owasp-benchmark-ci-baseline-2026-12-12.jsonl)

**CI isolation since 21 December 2026.** The job checks the SHA-256 of the reproducible Linux archive used for
packaging before it runs the tests. Cases in the SQL section share a mutable table, so CI runs that section
one case at a time. The other three sections keep four workers. On the release commit, two runs using four
workers reported [four](https://github.com/YurilLAB/WireZap/actions/runs/50712757943/attempts/1)
and [zero](https://github.com/YurilLAB/WireZap/actions/runs/50712757943/attempts/2) false positives with the
same 272 expected matches. The limit is still three per run. The job summary now shows that limit, the
worker count and the case totals. The recorded comparison runs still use four workers. Compare elapsed time
only between runs with the same worker count.

### Values with a dropped last character and files that only exist

Two gaps the [OWASP Benchmark](#owasp-benchmark) left open were closed on 19 December 2026. Both are in WireZap's core, as the parameter names are, because the scan rules themselves come from add-ons.

**A value whose last character the application drops.** All 28 reflected XSS cases the scan missed drop the value's last character, or replace it with `Z`, before they write it (`param.substring(0, param.length() - 1)`). The rule's payload then arrives as `<script>alert(1)</script` and is not found. A new injection point offers the same query, form, header and cookie values, and the parameter names where names are attacked, a second time, and adds one character (`z`) to every value a rule sets, so that the character the application drops is that one. A rule is offered a parameter there only when two things hold. First, the answer the scan already has shows the parameter's value without its last character and not whole, which costs no request (a value shorter than four characters is not judged). Second, one request with a random token gets the token back without its last character and not whole. The rules that scan the same request share the verdict. An alert raised there says in its other information that one more character followed the attack. `-config wirezap.ascan.cutTails=off` turns it off; `stats.wirezap.ascan.cutTails.probed` and `.attacked` count the probes. [Injection point](../zap/src/main/java/org/parosproxy/paros/core/scanner/VariantCutTails.java), [probe](../zap/src/main/java/org/parosproxy/paros/core/scanner/CutTailProbes.java)

**A page that only says whether a file exists.** Of the 109 path traversal cases the scan missed, 49 open the named file and print only `And file already exists.` or `But file doesn't exist yet.`. The path traversal rule looks for a file's content, so it cannot see them. WireZap's own rule, `300001 Path Traversal (File Existence)`, asks for a file every system has and for three names that no system has, all of the same length:

| Value | Example | What it rules out |
| --- | --- | --- |
| The file, behind a traversal | `../../../../../../../.././././etc/passwd` | |
| Two letters of its folder changed | `../../../../../../../.././././eqk/passwd` | A page that answers by the value's length or form |
| The file after a folder that does not exist | `../../../../../../../../qzkvw/etc/passwd` | A filter or firewall that knows the file's name |
| Its parts the other way round | `../../../../../../../.././././passwd/etc` | A search that finds pages about the same words |

It reports the parameter when the three names get one answer and the file, asked twice, gets another both times. Each answer is compared without the value it was asked with, however the page writes it (as sent, URL-encoded or as HTML character references). A page that shows the file's content is left to the path traversal rule. The letters of the names that are not there are drawn anew for every check, and each name is in a folder that does not exist. The first version used one fixed name (`etc/passwe`): the Benchmark's cases that write the named file created it, every later page then said it existed, and the rule found nothing. At medium strength it asks for `/etc/passwd` behind `../` and as an absolute path and for `Windows/win.ini` behind `../`, two requests each where nothing is found and five where something is; at a high threshold a second file (`/etc/hosts`, `Windows/system.ini`) must give the same sign. The alert is medium risk and medium confidence, with CWE-22. [Rule](../zap/src/main/java/org/zaproxy/zap/extension/ascan/FileExistenceScanRule.java)

**Results**, seeded with each test's inputs, a fresh container for each section and `/etc/passwd` read-only, two rounds of the final package, the same each time:

| Section (vulnerable tests) | Before: found, false positives | After: found, false positives | Requests before | Requests after |
| --- | --- | --- | ---: | ---: |
| Command injection (126) | 118, 0 | 118, 0 | 21,026 | 21,024 |
| SQL injection (272) | 272, 1 | 272, 0 and 1 | 141,863 | 141,936 |
| Reflected XSS (246) | 218, 0 | 246, 0 | 12,880 | 12,964 (+0.7%) |
| Path traversal (133) | 24, 0 | 75, 0 | 19,260 | 26,399 (+37%) |
| Score (mean of the four) | 0.751 | 0.875 | | |
| Requests | | | 195,029 | 202,323 (+3.7%) |

"Before" is the package of `959b1b0`, scanned the same way in the same lab (SQL injection: that commit's CI run). SQL injection's false positive is one of the nine safe cases its boolean check moves between, as before. The dropped-character probe sent 84 requests in the XSS section to find its 28 cases; the new rule sent 7,130 in the path traversal section, about six for each parameter. [Recorded rounds](benchmarks/owasp-benchmark-2026-12-19.jsonl) The CI gate's baseline is now these two rounds (118, 272, 246 and 75 found), with the same allowance as before for SQL injection's nine moving cases.

**False positives.** No safe case was reported in any round. As a wider check, the new rule alone was run over all eleven sections of the Benchmark (2,740 pages, 1,325 of them safe for their own class): it reported no safe case and nothing in nine of the ten other sections. In the command injection section it reported 45 vulnerable cases, and they are true: those pages run the value as a command, and the operating system's error tells a file that exists (`Permission denied`) from one that does not (`No such file or directory`). The [seeded corpus](#seeded-detection-corpus), scanned with the rule added to its path traversal class, gave the recorded results: 67 active and 89 passive seeded issues with the same 4 false positives in two scans, all 7 path traversal pages found and neither of that class's decoys reported, with as many requests as before (38,201 and 37,928 against 38,199). The clinic's three [editions](#clinic-editions) were scanned, with Chrome and without the Client Spider, with the rule added to their active rules, where any alert of it counts as a false positive because no edition has a page that only says whether a file exists: the rule reported nothing in the practice, patched or lookalikes edition, and each edition gave its recorded result (practice: 14 passive, 10 active and 1 browser finding with no false positive).

**What is left.** XSS: none. Path traversal: 58. Thirty-six cases open the named file for writing and show nothing of it; eleven add `/Test.txt` to the value before they look, so no known file can be named; nine read a header's name, which no rule attacks; two read a parameter's name that the names probe skips. The new rule found 44 of the cases that say whether the file exists and 7 of those that write it. Command injection: the same 8 as before.

Unit tests cover the injection point, its probe, the rules' use of them and the alert note. For the new rule they cover four pages it must report, two it must leave to the path traversal rule and nine that only look vulnerable: a page that answers every value alike, one that repeats the value, a file name looked up in the application's own folder, a filter that knows the file's name, a search, a page that answers by the value's length, a page that changes by itself, a cache, and one file's name giving the sign alone at a high threshold.

### Where a scan's time goes

On 19 December 2026 the daemon was profiled with Java Flight Recorder during an OWASP Benchmark scan (the SQL injection section, 141,952 requests), a scan of the seeded corpus (38,066 requests) and an Adaptive Spider crawl of the crawler-pitfalls site (848 requests), and the spider's parsers were timed on large real files. The aim was to find what WireZap's own code costs before changing any of it.

| Measured | Result |
| --- | --- |
| WireZap's scan code (injection points, probes, back-off, alert checks, response reuse) in the Benchmark scan | No method of it reaches 2% of the daemon's CPU samples |
| TLS handshakes in the Benchmark scan | About a quarter of the CPU samples. The Benchmark's server answers a header attack with `400` and closes the connection: 2,326 of the XSS section's 13,448 answers, and about as many new connections |
| The corpus scan | The daemon is mostly idle (1,557 CPU samples in 69 seconds): the active scan's 48 seconds are spent waiting for the site's answers |
| The Adaptive Spider in its crawl | 9% of the daemon's CPU samples; the passive scan rules took 88% (one bundled rule a third) |
| The crawl's 64 seconds | About 54 with no request in flight: a signed-in identity's requests go one at a time by design, and the fixture's page that never answers holds each identity for ZAP's 20-second read timeout |
| A crawl of an in-memory shop of 60 KB pages | 6 ms of the spider's own work for each request |
| Script reader, HTML reader, JSON reader | 50, 110 and 3 ms for each megabyte |
| The daemon's start and stop | 8 seconds to start; 5 to stop, 4 of them the network add-on closing its servers |

So the scan and the crawl spend their time waiting for the site and in the bundled add-ons, not in WireZap's code, and none of that code was changed for speed. Compiling the classifier's word patterns once, the one change that was tried, made no measurable difference and was not kept. Two things the measurements did find were fixed:

- **A large page was lost.** The HTML parser looks for an element's end with a method that calls itself once for each element of the same name inside it. A `<div>` around a list of 8,000 entries with a `<div>` each (a 4 MB generated index) overflowed the crawl thread's stack, the page was recorded as a gap and none of its 21,036 links was crawled. Such a page is now read again on a thread with a deeper stack: that page in 0.3 to 1.1 seconds, all 21,036 links. The first version of this gave the thread a 512 MiB stack and waited for it, and a review found two faults in it. A page of nested elements costs the parser the square of its depth (ten thousand nested `<div>`s, 110 KB, took it 24 seconds, and the four megabytes a crawl reads of a page would take hours): on a crawl thread such a page overflows at once, but on the deep stack it would hold a processor. And a crawl that was stopped left the thread reading. Now the page's tags, which the parser reads in one pass without calling itself, are counted first: the steps the parser's search for each element's end would take, and how deep its calls would go. A page over 50 million steps (about a second; the 4 MB index costs one million) is left as before, and a page within it gets a stack sized for it, at most 256 MiB (11 MiB for the index). At most two pages are read this way at once, and a thread keeps its place until it has ended, so stopping crawls again and again never leaves more than two; a stopped crawl returns at once and the thread stops before its next element; a read not done in 60 seconds is given up the same way. On the calibration pages the estimate stayed within 20 to 34 ns of parser time a step, and with the JIT off every page read in the stack it was given (the most a level took was 355 bytes of the 512 allowed). Pages of 20,000 nested `<div>`s, of `<div>`s and `<span>`s in turn and of nested lists, which the first version would have read for minutes each, are now left in under a second; the tests of this run on Linux, on Windows, on macOS and with the JIT off. [Parser](../zap/src/main/java/org/zaproxy/zap/extension/adaptivespider/crawl/HtmlPage.java), [deep pages](../zap/src/main/java/org/zaproxy/zap/extension/adaptivespider/crawl/DeepPages.java)
- **The packaged scans waited five seconds at a time.** The baseline, full and API scan scripts looked at the Traditional Spider, the active scan and the passive scan queue every five (or two) seconds, so a crawl that ended after one second was waited on for five. They now look after 0.5, 1, 2 and 4 seconds and then every five (the passive queue after 0.25, 0.5 and 1, then every two). The Traditional Spider and the active scan were first polled as fast as the API answers, in 40 and 10 runs, to check that neither reports 100% before it has ended; the AJAX and Client spiders, whose status can read "stopped" before their browser starts, keep the five seconds. On the seeded corpus the three stages together went from 24.2 to 22.1 seconds (the crawl's wait from 5.0 to 1.6, the active scan's from 15.2 to 12.7) with the same 408 URLs and 600 alerts; the passive scan of the crawl's pages, about nine seconds, is what the rest waits for. [Script](../docker/zap_common.py)

### Five-page discovery check

Three runs used fresh profiles, an isolated loopback HTTP server and the Spider 0.20.0 and Client Side Integration 0.35.0 add-ons in the upstream ZAP 2.17.1 Linux distribution. Those versions match the WireZap manifest. The server records each request independently. The HTTP check requires a GET to the exact declared URL, including its query. The browser document check also requires a single `Sec-Fetch-Dest: document`, a compatible navigation mode when present, and no speculative purpose marker. Duplicates, background fetches, frames and auxiliary files remain in the request totals. The separate browser observer checks what was visible. [Fetch Metadata](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Sec-Fetch-Dest)

| Engine | Seed and two HTML-linked pages | Link inserted by JavaScript | Page opened by a button | Distinct fixture pages per run |
|---|---|---|---|---|
| Traditional Spider | 3 of 3 | 0 of 1 | 0 of 1 | 3 of 5 |
| Client Spider with Firefox 153 | 3 of 3 | 1 of 1 | 1 of 1 | 5 of 5 |

The chapter link appears twice and leads to the same appendix. The Traditional Spider also requested `robots.txt` and `sitemap.xml`. The browser requested a favicon. The fixture returned 404 for those files. The table measures arrivals at these five known pages. It gives no estimate of recall on other applications or of finding accuracy.

Three additional runs of the merged WireZap core (`2d58533`) with its full Linux add-on set also reached 3 of 5 and 5 of 5. The server recorded 7 GETs for the Traditional Spider and 15 for the Client Spider in each run. For the browser, eight GETs requested documents, one fetched a favicon and six had an empty fetch destination. A fresh-profile comparison with only the PTK 0.11.0 add-on omitted reached the same five pages with nine GETs. These measurements describe this fixture and bundle. They do not establish the add-on's impact on other sites.

To repeat on Linux, supply the extracted distribution and an installed Firefox binary. The fixture creates its own site and fresh profile for each engine, then prints both the reached pages and the request counts. [Fixture source](../tests/live_wirezap_spider_discovery.py)

```sh
python3 tests/with_loopback_only.py python3 tests/live_wirezap_spider_discovery.py /path/to/distribution /path/to/firefox
```

To drive the browser spiders with Chrome, pass a Chrome executable and `--chrome`. The ChromeDriver bundled in the Linux add-on set must match the browser's major version. Run as root, for example in a container, the fixture starts Chrome with `--no-sandbox`. On the field-guide edition (`--field-guide`, eight pages), Chrome for Testing 158 in a local container gave the same results as Firefox 161 on the Java 17 CI runner (`b41432b`). Both used the same packaged build line, the same fixture and a loopback-only namespace:

| Run | Chrome for Testing 158 | Firefox 161 |
| --- | --- | --- |
| Client Spider | 8 of 8 pages, 22 requests | 8 of 8 pages, 22 requests |
| Traditional Spider | 6 of 8 pages, 10 requests | 6 of 8 pages, 10 requests |
| Client Spider with the appendix link removed | 4 of 8 pages, 12 requests | 4 of 8 pages, 12 requests |
| Legacy AJAX job on the Client Spider | 8 of 8 pages, 22 requests | 8 of 8 pages, 22 requests |

With [crawl response reuse](#repeat-crawl-requests), the same Chrome checks reached the same pages with fewer requests at the site: the Client Spider made 9 requests and answered 13 from the inventory, the Traditional Spider 8, the Client Spider with the appendix link removed 5, the legacy AJAX job 9 and the native AJAX Spider 9 for 8 of 8 pages. The site pair and reading list checks also passed with Chrome.

Each HAR export matched the fixture's server log. The removed-link runs reached none of the four disconnected pages, as expected. These are single runs on one fixture.

```sh
python3 tests/with_loopback_only.py python3 tests/live_wirezap_spider_discovery.py /path/to/distribution /path/to/chrome --chrome --field-guide
```

Each engine has a 130-second outer deadline. The runner must observe the launcher exit within that budget. If the runner itself is paused across the deadline, it reports a timeout because the exit time is uncertain. The fixture records the pages observed before a timeout, process error or cancellation. `runner_stop` describes how the launcher stopped and `process_exit_code` records the launcher’s return code when available. `missing_required` lists pages missing from that engine’s baseline. A `fixture_status` of `passed` requires a successful process exit, every required page and agreement between the HAR export and the server log. On a job failure the fixture still measures the other engine and exits with an error. Ctrl+C or SIGTERM stops the comparison after recording the interrupted engine. At the end of each job the fixture cleans up workers left in the launcher's process group before the next profile starts.

A fault test ran the packaged Client Spider against a loopback server that accepted the seed requests and withheld its response. Both runs used a shortened 25-second deadline, Firefox 153 and separate PID namespaces. Each observed one document GET and one background GET. Half a second after the fixture returned, the previous runner (`8f6fd50`) had emitted no coverage row and still had eight live driver or browser processes. The revised runner recorded the two requests, four missing fixture pages and a wall timeout, with zero live child processes. The seed counts as a request arrival here. The server sent no page body.

### Run health and exported evidence

A normal fixture run now exports the packaged engine's HAR into its private temporary profile workspace. WireZap checks each expected method, URL, HTTP 200 status and body digest. A second pass requires document request evidence on that same exchange. The fixture compares both resulting page sets with the server's independent arrival log. A missing or unreadable export, or a disagreement about any inventory page even when totals match, leaves the fixture incomplete. On the five-page site the Traditional Spider verified three HTTP pages and supplied zero browser documents. The Client Spider verified all five in both categories. These counts establish retrieval on this site. The browser-state reader separately checks visibility and role. [ZAP HAR export](https://www.zaproxy.org/docs/desktop/addons/import-export/automation/), [assessment evidence](assessment-evidence.md)

The packaged Python scripts that poll a spider through the local ZAP API now read its percentage once per interval. A valid 0–99 percentage keeps the monitor waiting within the configured run duration. A 100 is the add-on's terminal signal. The monitor requests a stop for that run ID on budget expiry, invalid progress, loss of the control connection or a keyboard interrupt. Budget expiry is reported as a time limit and the scan continues. The other causes end the scan. A zero duration allows long-running work while the control API stays responsive. On the Linux scripts' main thread, the start acknowledgement and configuration calls have a 30-second timeout. A rejected Client Spider duration prevents startup. Status reads take the smaller of 30 seconds and the time left in the run, with a one-second allowance for the last reply. Cleanup has a separate five-second timeout. An embedding application that owns the alarm or calls from another thread retains control of its own I/O timeouts. The monitor cannot confirm a remote stop when the daemon no longer answers.

With a scripted one-minute budget and progress held at 47%, the previous monitors still polled past 70 seconds of simulated time. Both revised monitors requested a stop at 60 seconds. A healthy three-sample trace took five status requests before the change and three afterwards. Scrapy records why a spider stopped, and Crawlee treats request timeouts and terminal failures as distinct lifecycle events. [Scrapy completion statistics](https://docs.scrapy.org/en/latest/topics/stats.html), [Crawlee request lifecycle](https://crawlee.dev/js/docs/guides/request-lifecycle)

The pinned Traditional Spider compares whole elapsed minutes with its limit, so a one-minute budget ends on its own only after two minutes. The Client Spider schedules its own limit from when its run starts. The earlier monitor stopped a run still in progress at its budget and failed the scan, so a packaged API scan whose crawl reached its time limit exited with status 3. A control request that stalls before the budget still ends the scan.

Client Spider 0.35.0 also reports `100` for a normal end, its own time limit and a stop request. The packaged scripts now read its global counters before and after each run. A run that completed no browser task fails the scan with exit status 3. A time limit logs a warning and keeps the alert-based exit status. The generated Automation Framework plan adds the same two checks as job tests on `stats.client.spider.task.finished` and `stats.client.spider.event.max.time`. Unreadable counters leave the outcome unknown and log a warning.

| Packaged run with Chrome for Testing 158 | Automation Framework plan | API scripts |
| --- | --- | --- |
| Three linked pages | Both job tests passed and ZAP exited 0. The browser made 26 requests. | `completed`, three browser tasks and no warning |
| Default Firefox browser, not installed | The browser test failed `[0 < 1]` and ZAP exited 1, so the baseline exits 3. | The Client Spider raised an I/O error, so the baseline exits 3. |
| Endless links with 1.5-second responses and a one-minute budget | The time-limit test warned `[1 != 0]`. ZAP exited 2 and wrote the summary. | Both spiders stopped at 60 seconds with warnings and the scan continued. |

The `spiderClient` job and the API scan action default to headless Firefox and ignore the global browser option, so the Chrome runs named the browser in the plan and the scan request. The `--ajax-spider` option uses the Client Spider stand-in, which defaults to headless Firefox. Before this check, a stand-in run whose browser could not start reported `stopped` after 10 seconds with zero results, and the script continued. The scripts now compare the same counters around an AJAX Spider run. A stand-in run that completed no browser task fails with `WZ-BROWSER`, and a time limit logs a warning. A separately installed AJAX Spider add-on leaves the counters unchanged, so its outcome stays unknown and nothing is reported. The generated plan adds warning-level tests to the `spiderAjax` job. The baseline script fails the run when the browser test fails but the stand-in test passes, and it hides both results from the plan output. Against the packaged Linux build without Firefox, the plan and the legacy scan both failed with `WZ-BROWSER` and published no report. That is exit status 16 in detailed mode and 3 by default. Through the API with Chrome for Testing, the stand-in completed three browser tasks and the scan passed with no warning.

Both desktop spider panels share a progress display. A burst of 1,000 worker notifications while the Swing event thread was busy triggered 1,000 toolbar refreshes before the change and one afterwards. The refresh reads the selected run's current model. Growing the progress range from 10 to 200 now displays a current value of 150 on the first update. Clearing finished runs preserves the selected running crawl and its stop controls. The active count also updates when a run starts or the session resets. A delayed start notification for a run already in the selector uses the existing entry.

### Crawler measurement research and checks

| Published practice or study | What we tested in WireZap |
| --- | --- |
| Google describes separate fetch, render and index stages. Bing exposes both its indexed record and a live fetch. [Google Search](https://developers.google.com/search/docs/crawling-indexing/javascript/javascript-seo-basics), [Bing URL Inspection](https://blogs.bing.com/webmaster/2020/9/Introducing-the-Bing-Webmaster-Tools-URL-Inspection-Tool/) | A speculative Chromium fetch can request a document before anyone opens it. On the local site Chromium fetched a second URL with a speculative purpose marker. Only the first navigation qualified for document coverage. |
| Cloudflare publishes job-wide stop reasons and individual URL outcomes. Amazon documents how a timed-out operation may already have taken effect. [Cloudflare crawl lifecycle](https://developers.cloudflare.com/browser-run/quick-actions/crawl-endpoint/), [Amazon Builders' Library](https://aws.amazon.com/builders-library/timeouts-retries-and-backoff-with-jitter/) | A controlled local API delayed the final percentage reply by four seconds. Both previous monitors reported success around 64 seconds on a 60-second budget. The revised monitors timed out around 61 seconds, including their final one-second status allowance. Each requested one stop for its known run ID. An unacknowledged start leaves the run ID unknown. |
| Demir and colleagues reviewed 117 web measurement papers and compared 24 setups over 4.5 million page visits. Zeber and colleagues found differences in third-party requests between automated crawls and an opt-in sample of over 50,000 Firefox users. [Demir et al., WWW 2022](https://doi.org/10.1145/3485447.3512214), [Zeber et al., WWW 2020](https://doi.org/10.1145/3366423.3380104) | Repeated runs use fresh profiles, record the two engine versions, and count every GET alongside distinct verified pages. On this five-page site, six extra background GETs in the WireZap bundle added zero pages. A repeat on the same site tests repeatability. |
| Hantke and colleagues checked archived browser measurements against instrumented execution. Common Crawl documents historical cases where its archives lost the indication that a transfer was truncated. [Hantke et al., USENIX Security 2025](https://www.usenix.org/conference/usenixsecurity25/presentation/hantke), [Common Crawl errata](https://commoncrawl.org/errata) | Cross-browser controls compare the response at the local server, the browser's completion event, and the exported byte counts. A proxy can decode a compressed body and replace the origin length. The downstream archive alone cannot prove what happened on that upstream connection. |

The packaged-daemon check includes a `202 Accepted` response with a status URL, two binary responses with missing or empty media types, and a fresh session that retrieves only the seed page. The core HAR exporter now base64-encodes nonempty untyped bodies so the exact bytes can be checked. Its export and the bundled Import/Export add-on independently preserved the same ten bytes in a binary control. Missing bodies in old captures remain unverified. A verified 202 establishes receipt of the accepted response. Verifying the eventual job result requires separate evidence. [HTTP representation metadata](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.3), [Microsoft asynchronous request-reply](https://learn.microsoft.com/en-us/azure/architecture/patterns/asynchronous-request-reply)

The transfer comparison used 112 real Firefox 153 and Chromium 151 captures. Each protocol (HTTP/1.0 and HTTP/1.1) and browser ran seven known outcomes across four fixture variants, including empty and Unicode content. On identical input, WireZap `6de00ba` credited 12 incomplete transfers. The revised reader accepted all 32 complete controls and rejected all 80 negative controls, including all 32 deliberately shortened transfers. Eight separate cache and revalidation captures retained their earlier decisions. The packaged proxy test also delivered a plain response 37 bytes short of its declared length. Its capture retained that discrepancy and failed the full-body check despite a matching digest of the received prefix. [HTTP message framing](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3), [live packaged check](../tests/live_wirezap_har.py)

In separate benchmark checks, Chromium's speculative request and a query variation fetched the expected content without meeting the exact page criterion. The corrected server grading matched every one of 12,000 generated request cases. The two packaged engines also passed concurrently in one isolated network with ports 8080 and 18589 occupied. The Java 17 CI job runs both spiders against the verified Linux archive and compares their HAR exports with the local server.

### Repeat a paired package comparison

Use the same local fixture and installed Firefox for both Linux archives. Each attempt starts a fresh profile. Each successive pair reverses the order of both builds and both engines. Two pairs exercise each build first and second for each engine. The JSON Lines file records archive and fixture hashes, runtime versions, the individual attempts, and a final summary. Use a new output filename. [Paired benchmark](../tests/benchmark_wirezap_spiders.py)

```sh
python3 tests/with_loopback_only.py python3 tests/benchmark_wirezap_spiders.py \
  /path/to/baseline_Linux.tar.gz /path/to/candidate_Linux.tar.gz \
  /path/to/firefox comparison.jsonl --pairs 2
```

Read the planned, attempted and passed counts together. A failed attempt remains in the record and suppresses the paired medians. An interrupted file without a summary is incomplete. The request and page deltas subtract baseline from candidate within each pair. The summary also counts pairs with different page identities, so exchanging one page for another is visible even when totals agree. Wall time for each attempt includes startup, export and shutdown. Fixture repetitions measure repeatability on one site. Stafeev and Pellegrino evaluated three coverage measures on nine applications, two benchmark applications and 10,000 websites, and found that results depended on the metric and setup. [USENIX Security 2024](https://www.usenix.org/conference/usenixsecurity24/presentation/stafeev), [Google Benchmark on interleaving](https://github.com/google/benchmark/blob/main/docs/random_interleaving.md)

The December 2026 comparison records each requested path, page identity and HAR verdict. It compares upstream ZAP 2.17.1 with the WireZap package, then checks repeatability by using the WireZap package in both arms. The two experiments shared a machine and ran in separate network namespaces during overlapping time windows. Use these records to compare coverage and request counts. [Upstream comparison](benchmarks/spider-upstream-comparison-2026-12-06.jsonl), [same-build control](benchmarks/spider-same-build-control-2026-12-06.jsonl)

The origin assigns an opaque receipt to each actual GET response. The benchmark checks each receipt exactly once against the server record, including duplicate visits and auxiliary 404s. It checks the request, browser fetch metadata, response status, media type, length and body. The packaged add-ons can export an empty seed placeholder, which is counted separately. Receipts bind observations inside this controlled experiment. They are visible in the HAR and provide no authentication of an untrusted capture.

Two genuine captures from each packaged spider supplied 10 equivalent controls and 22 prespecified damaged or substituted variants. The previous grader at `f0bf092` passed 18 of the 22 damaged variants. In a separate 10-case challenge it also accepted altered lengths, MIME types, failed transfers or invalid seed placeholders. The revised grader accepted all 10 controls and rejected all 32 faulty variants. These related variations came from four captures. [Expected and observed decisions for all 42 cases](benchmarks/spider-export-challenge-2026-12-06.csv)

A second replay used six genuine exports from the two packaged engines. Each export supplied seven equivalent variations and twelve damaged variations. At `f650d09` the benchmark accepted 66 of the 72 damaged variations and rejected six valid ones where every root request used an empty path. The corrected grader accepted all 42 equivalent variations and rejected all 72 damaged ones. The empty path and slash identify the same HTTP root for these GET requests. Failed or redirected seed entries now fail the comparison, as do range or encoding claims on the fixture’s known full, uncompressed responses. [Results by variation](benchmarks/spider-har-replay-2026-12-06.csv), [HTTP URI normalization](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.3)

The five-page removal control removes the chapter’s only link to the appendix while preserving the inventory. A valid negative control reports successful engine exit, a matching HAR, and the appendix as the only missing required page. Traditional then reaches two pages and Client reaches four. A crash or an unreadable export fails the control even if the appendix is missing.

The packaged discovery job now selects the eight-page field-guide edition. From the appendix a public field notebook links to a winter survey method and boardwalk access notes. The latter link includes a section fragment. Each engine row lists the exact notebook pages it reached and missed. The site-tree exporter can also create an empty GET reference for an intermediate directory. The grader recognizes these references only at the root or at an exact ancestor of an observed inventory page. The expanded result counts root seeds and directory references separately. Both contribute zero page visits, and each origin response still needs its own receipt. The original five-page inventory is still the default for the standalone comparison command. Run the same command with `--field-guide` to select the expanded edition.

The expanded removal control deletes only the chapter-to-appendix link. The appendix and all three notebook pages still serve their full responses. The positive run checks retrieval of the notebook, and the control requires zero requests for those four disconnected paths and a matching export for the remaining pages. Traditional is graded on verified HTTP retrieval and browser engines on document requests. This control also catches a crawler that receives the answer paths as seeds.

A separate manual control replaced the root page’s button click handler with the HTML `disabled` attribute while keeping its destination in the inventory. Upstream ZAP 2.17.1 and WireZap each reached the same three pages with Traditional. Client reached four pages in both packages and reported only `/button-page` missing. The fixture recorded 7 upstream and 11 WireZap GETs for Client. All four launches exited successfully and their exports matched the server records.

## Review a recorded browser map

From the repository root, supply an independently prepared inventory and a recording from a trusted observer. Both use UTF-8 JSON. Existing Client Map YAML and HAR files lack the observation fields required here. The Firefox fixture implements the first adapter for a known application. The reader makes no browser or network requests.

```sh
python3 -m tools.wirezap.browser_map inventory.json recording.json
mkdir outgoing
python3 -m tools.wirezap.browser_map inventory.json recording.json --share-to outgoing
```

The **browser state report** gives the number of distinct expected states observed in the foreground and the number still unverified. Its location counts give distinct inventory locations with a reference, any HTTP response, or a top-level navigation recorded in the intended tab and identity interval. A 404 or a prefetch may contribute a response. Locations may appear in several columns. Multiple expected screens can also share one location. The report contains only totals, fixed status labels and completion reasons. For external recipients, the ZIP contains a fresh `report.json` with neutral archive metadata. [Sharing guide](assessment-evidence.md#share-a-redacted-archive)

To investigate a missed screen, run the reader with `--state-diagnostics private-states.json`. Choose a new private filename. Each row identifies the expected location and condition, and shows whether that location was referenced, returned any HTTP response or was navigated to. The `visible` flag applies to the individual condition. Two conditions at the same location can have different outcomes. The file includes SHA-256 hashes of both inputs.

The private row also reports `location_visits`, counting recorded navigations to that location in the selected tab with the expected identity and scope. `first_visible_on_visit` gives the one-based visit on which the condition first satisfied all visibility checks, or `null` if it was never verified. Replayed events retain their original sequence number and count once. These fields can explain what a revisit contributed even when the run ended early.

A loopback Firefox fixture served identical HTML on four requests to the same planner URL. The first visit showed the initial screen. The second showed a returning-visitor message using session storage. The third added no new visible state, and a fresh browser context showed the initial screen again. The regression checks the visible result, the input bytes and the first visit recorded for each condition. [Firefox fixture](../tests/live_wirezap_browser_states.py), [browser session storage](https://developer.mozilla.org/en-US/docs/Web/API/Window/sessionStorage)

Unverified conditions may list `document_hidden`, `element_hidden` or `outside_viewport` when a correctly bound observation recorded that condition. The list can combine failures from several attempts. An empty list on an unverified condition means there was no qualifying observation to explain the miss. One valid visible observation verifies the state and clears earlier gaps from its row. The public JSON and recipient ZIP retain their existing totals. Publish the ZIP in a separate invocation.

The command returns 0 for complete evidence, 3 for a valid incomplete report, 1 for an invalid input or output failure, and 2 for argument errors. An interrupted run stays incomplete even when it already witnessed every expected state. A missing event or contradictory replay prevents publication.

### Inventory and recording format

Use opaque, case-sensitive IDs containing up to 128 ASCII letters, digits, hyphens or underscores, beginning with a letter or digit. Supply a new run ID for each recording, one isolated browser context and the intended top-level tab. The following inventory expects two different visible conditions at the same location.

```json
{
  "schema_version": 1,
  "run_id": "example_run",
  "context_id": "isolated_context",
  "tab_id": "primary",
  "role_id": "reader",
  "states": [
    {"location_id": "settings", "condition_id": "overview_visible"},
    {"location_id": "settings", "condition_id": "preferences_visible"}
  ]
}
```

The capture includes `schema_version: 1`, matching `run_id` and `context_id`, the lowercase SHA-256 of the exact inventory file bytes in `inventory_sha256`, an `events` array, the count of distinct sequence numbers in `event_count`, and a `stop_reason`. Allowed stop reasons are `exhausted`, `time_limit`, `cancelled`, `observer_lost` and `error`. The trusted observer binds the events to the recording. A matching inventory digest detects a changed inventory. It cannot authenticate a recorder or prove the truth of its assertions.

Every event has a one-based `seq`, `kind` and `tab_id`. First deliveries must follow sequence order. Repeating the same sequence with the same typed observation is idempotent. An explicit event `run_id` or `context_id` must match the capture. A capture may hold events on other tabs within that context. Only the declared tab can supply coverage.

| Event kind | Additional required fields | Meaning |
| --- | --- | --- |
| `identity` | `role_id`, `verified` | Starts a new identity interval and clears the current navigation. Record a fresh navigation observation after confirming the intended role. |
| `reference` | `location_id`, `in_scope` | Records a reference to a location. |
| `response` | `location_id`, `in_scope`, `status` from 100 to 599 | Records an HTTP response associated with a location. Response-body verification remains a separate HAR check. |
| `navigation` | `navigation_id`, `location_id`, `in_scope` | Records the current top-level location, including same-document fragment transitions. Use a fresh navigation ID for each transition in the intended tab. |
| `visible` | `navigation_id`, `location_id`, `condition_id`, `role_id`, `identity_verified`, `document_visible`, `element_visible`, `in_viewport` | Credits an expected condition only when the current in-scope navigation, intended role and all four observation flags agree. Observed identity loss on the current in-scope page ends that identity interval, including when a redirect lands on a sign-in page outside the inventory. |

Use JSON booleans for every flag. Each input is bounded to 8 MiB, with at most 10,000 distinct declared states and 50,000 event entries including repeat deliveries. The report keeps state names, role, run IDs, URLs, selectors, raw observations and hashes private. A distinctive combination of counts can still be recognizable.

For a low-impact comparison on a fixture you control, keep the site build, role, declared inventory and request budget fixed. Count arrivals at the server separately from unique HTTP locations in the report. Re-reading a saved capture adds no requests to the site. Repeated network visits and repeated event deliveries have different costs, even when both lead to the same state count.

## What WireZap can verify today

The original assessment format accepts private assertions about the run and can check exact recorded HAR requests against expected response bodies. Its public report contains an expected route count, reached count, and coverage status. It does not have fields for a browser state, a role on each observation, or the capture producer. The existing loopback test verifies ordinary proxy traffic through a packaged daemon. [Evidence guide](assessment-evidence.md), [assessment reader](../tools/wirezap/assessment.py), [coverage evaluator](../tools/wirezap/coverage.py), [live fixture](../tests/live_wirezap_har.py)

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

The optional Firefox fixture now exercises the first acceptance case against a local HTTP server. It checks the actual visible headings, waits for the final render, verifies that the document survived the fragment change, and counts requests at the server. Each fresh browser context received one identical HTTP 200 shell. The healthy case displayed both expected screens. The negative control displayed the first screen and an unavailable message in place of the second. This establishes the fixture's expected counts. The fixture now supplies the same observations through the offline browser map reader. In each run the report counted one referenced location, one location with an HTTP response and two navigated locations. Visible-state totals agreed with the independent heading assertions in both runs. No second request was required for a fragment transition. Integration with a packaged spider recorder remains pending. [Fixture source](../tests/live_wirezap_browser_states.py)

The browser fixture checks 14 CSS conditions against screenshots of the fixed page. It compares the original viewport, two frames with the target’s paint suppressed, and a restored viewport. It requires stable references and checks both the number of changed pixels and the condition ID that received credit. Four positive and ten negative controls include a one-pixel row (200 pixels), opaque and transparent covers, an unrelated same-color element, zero opacity and full clipping. Independently decoded Firefox 153 and Chromium 151 screenshots exposed five false visibility credits in a 16-case comparison of the old observer. The revised witness agreed with all 16. This measures pixel contribution on settled fixture pages. It does not establish legibility or attention. [Fixture](../tests/fixture_wirezap_visibility.py), [web-platform-tests rendering references](https://web-platform-tests.org/writing-tests/reftests.html), [Intersection Observer](https://www.w3.org/TR/intersection-observer/#intro)

The same command also checks two server-authenticated roles at one fixed panel URL. Two fresh browser contexts receive separate HttpOnly session cookies. The fixture checks the heading in each context and queries a separate server identity endpoint. Each role verifies its own screen. An inventory for the wrong role receives no credit. After the server expires the reader's session, the browser still holds its cookie and follows a 303 redirect to an unlisted sign-in page that returns HTTP 200. The reader report preserves the earlier verified screen and marks the run incomplete. The other role stays verified. The server checks the entire trace of eleven requests. This fixture provisions sessions directly. Checking the packaged Client Spider's login flow and exported evidence remains open. [Role fixture](../tests/fixture_wirezap_browser_roles.py)

With Python Playwright 1.62.0 and its Firefox browser installed, run the fixture from the repository root on Linux. The validation used Firefox 153.0. Install the optional browser before entering the isolated namespace.

```sh
python3 -m playwright install firefox
python3 tests/with_loopback_only.py python3 tests/live_wirezap_browser_states.py
```

| Work | Status | Evidence required to advance |
| --- | --- | --- |
| Upstream comparison and version 1 review | Tested and validated | Checked the documented behavior, nine baseline cases and 256 pinned exporter combinations. Recheck the guidance and exported fixture after an upgrade. |
| Firefox fragment fixture | Tested and validated | One shell per run, with two of two and one of two expected views. Compare a future recorder's independent output against this fixture. |
| Server-verified browser roles and expiry | Tested and validated | The Firefox fixture distinguishes two active roles, rejects the wrong role and tracks loss of identity at an unlisted in-scope sign-in page. Compare a packaged recorder's events with these independently observed outcomes. |
| Offline browser evidence and report format | In progress | The standalone reader passed recorded Firefox and synthetic checks, including hidden conditions, 404s, other tabs, wrong roles, stale navigations, duplicate deliveries, missing events and contradictory inputs. Capture authentication, per-engine adapters and linking to the HTTP report remain pending. |
| Packaged browser collection | In progress | The packaged scripts and generated plan fail a Client Spider run that completed no browser task and report its time limit separately. Independently compare fixture arrival logs, expected visible states and the exported record in fresh profiles. The AJAX Spider stand-in gets the same browser check. Test each supported browser and fail the run if the extension did not start. |
| Team review and comparison | Pending | Have a reviewer identify the missed screen, explain its cause from the private record, and share only the public summary. Confirm an earlier record and changed role cannot imply improved coverage. |

With Atheris installed, fuzz the offline report using a writable scratch corpus. Run this target with Python assertions enabled so every generated case is graded. The target exercises valid, incomplete, replayed, misbound and malformed captures with independent expected totals.

```sh
PYTHONPATH=. python3 tests/fuzz_wirezap_browser_map.py -seed=501782 -runs=100000 -max_len=128 /path/to/synthetic-browser-corpus
```

Run the proposed checks against the same versioned fixture before changing measurement thresholds. Record the browser and add-on versions, time budget, each attempted run, and disagreements between the fixture and the evaluator. A conflicting observation or unavailable browser leaves that acceptance check open.
