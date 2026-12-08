# Browser coverage evidence

WireZap can now summarize a private recording of which screens a particular browser and role saw. It counts references, HTTP responses and top-level navigations separately from expected visible states. A browser capture adapter for the packaged spiders and a combined run comparison remain in progress.

## Table of contents

- [What the tools show](#what-the-tools-show)
- [Five-page discovery check](#five-page-discovery-check)
- [Good and bad site benchmark](#good-and-bad-site-benchmark)
- [Live handoff on a shared reading list](#live-handoff-on-a-shared-reading-list)
- [Museum coverage and shared-session history](#museum-coverage-and-shared-session-history)
- [Repeat crawl requests](#repeat-crawl-requests)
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

WireZap now keeps a short-lived inventory of the responses each spider receives. When the Traditional, AJAX or Client Spider sends a `GET` that matches one it sent in the last 60 seconds, WireZap answers it with the recorded response instead of asking the site again. A match has the same URL, cookies, `Authorization` field and the request fields the response names in `Vary`. The scheme and host compare case-insensitively, a default port matches no port, and an empty path matches `/`, as in RFC 9110, section 4.2.3. [Crawl response inventory](../zap/src/main/java/org/zaproxy/zap/network/CrawlResponseReuse.java)

- Each spider is answered only with responses it received itself, so a response the server built for the Traditional Spider is never shown to a browser.
- A browser's document request (`Sec-Fetch-Dest: document`) is answered only with the response to an earlier document request. The first navigation to each page still reaches the site and counts as browser evidence. Later reloads and extension fetches of that page are answered from it. A shared-session run without this rule showed why it matters: the Client stage sent another kind of request for most pages first, the later navigation was answered from that response, and browser document receipts fell from 14 routes to 6.
- A request with any method other than `GET`, `HEAD`, `OPTIONS` or `TRACE`, from any part of WireZap, removes the entries for its host before it is sent and again after it completes. A response that sets a cookie removes the entries for its host and cookie domain. Opening or creating a session clears the inventory.
- The inventory keeps only complete `200` responses of up to 2 MiB, and at most 2,048 entries or 64 MiB in total. It skips event streams, `Vary: *`, truncated bodies and requests with conditional, `Range`, `Upgrade` or `no-store` fields.
- A browser request that asks to revalidate, such as a reload with `Cache-Control: max-age=0`, still goes to the site, and its response replaces the recorded one. The Traditional Spider's requests carry `Pragma: no-cache` and `Cache-Control: no-cache` because ZAP adds them to every request it builds. Those two defaults alone do not count as a request to revalidate.
- A spider that sends requests as a user, with the global HTTP state or to a download file always asks the site.
- The inventory keeps responses marked `no-store` or `no-cache` for the 60 seconds. They are already recorded in the session, and a spider that reloads a page to reset it needs that document, not a newer copy.
- A reused exchange has an `Age` field, as RFC 9111, section 5.1, requires of a stored response. Its history note gives the time of the original response. It is not marked as received from the target, so passive scan rules check its request but not its response, which they checked when it first arrived.

Start WireZap with `-config wirezap.crawl.reuse.maxAge=0` to turn the inventory off, or give another number of seconds. The statistics `stats.wirezap.crawl.reuse.served`, `stats.wirezap.crawl.reuse.stored` and `stats.wirezap.crawl.reuse.invalidated` count its work.

The fixture graders accept a reused exchange only as a copy. Its single `Age` value must be a whole number, and it must repeat the receipt of an exchange in the same capture that reached the origin, with the same URL and body, a `GET` and status `200`. A copy never counts as a page GET, a document request or a finding. A second entry for one receipt without `Age` is still rejected as a replay. The museum graders report copies as reused page responses, and the five-page check reports them as `reused_copies`. The site pair and reading list use the same rule. Pass `--chrome` to either museum runner to drive the browser spiders with Chrome instead of Firefox. [Independent grader](../tests/benchmark_wirezap_museum.py), [shared-session grader](../tests/benchmark_wirezap_museum_session.py), [site pair and reading list](../tests/evidence_wirezap_site_pair.py), [five-page check](../tests/live_wirezap_spider_discovery.py)

The offline HAR evaluator treats a reused exchange as it treats a browser cache hit: an observation of the route when its status and body match. A document copy can only follow a document request that reached the site, so the session also holds the original exchange; an export filtered by time or context can still leave it out. [HAR evaluator](../tools/wirezap/har.py)

On 8 December 2026 one machine ran the earlier build (`6998b64`) and this change (Linux archive SHA-256 `b48ce53b5adccf142ffd7c3dcd1026a938e70c3745e1df49bd3747f1da512349`) with Chrome for Testing 158, both origins in scope and the budgets above. Each run is a fresh independent session. The two runs after the change are listed together. [Recorded independent results](benchmarks/museum-independent-2026-12-08.jsonl)

| Provider | Build | Routes with verified GETs | Routes with a browser document request | Page GETs at the site | Repeat page GETs | Reused page responses |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Traditional | Before | 15 | 0 | 17 | 2 | 0 |
| Traditional | After | 15, 15 | 0, 0 | 15, 15 | 0, 0 | 2, 2 |
| Client | Before | 15 | 15 | 49 | 34 | 0 |
| Client | After | 14, 16 | 14, 16 | 14, 16 | 0, 0 | 36, 34 |
| Native AJAX | Before | 13 | 13 | 36 | 23 | 0 |
| Native AJAX | After | 13, 13 | 13, 13 | 13, 13 | 0, 0 | 23, 23 |

After the change, each spider sent one GET to the site for each page it reached. Coverage stayed within the spread of earlier trials. In the first run after the change, the Client Spider missed the button-generated river trail, as it did in the second trial on 7 December. In the second run it reached all 16 pages, including the teachers' pack. Together the three spiders reached 16 pages before the change and 15 and 16 after, with document requests for 15, 14 and 16. Every origin receipt matched, and no run left the declared scope or requested a disconnected control.

In the shared session, the Client stage made 60 page GETs before the change, 58 of them to pages Traditional had already fetched, and 23 in each of two runs after it. Its repeat page GETs fell from 44 to 7, and it reused 31 page responses. Each remaining repeat is a page the browser first fetched with `Sec-Fetch-Mode: cors` and then opened as a document. Browser document requests covered 14 routes before the change and 13 in both runs after. Two further runs of each build, counted from the origin receipts, gave 13 document routes each, with 54 Client page GETs before the change and 23 after. In those two earlier-build runs the Client Spider did not open the print workshop either, the route the recorded runs after the change also missed. The whole session made 89 origin requests before the change and 50 after. [Recorded shared-session results](benchmarks/museum-shared-session-2026-12-08.jsonl)

The spiders still share only their responses and the Sites tree. A list of verified routes or browser states cannot yet pass from one spider to the next: the Client Spider job takes one starting URL and rebuilds its own state graph, and the native AJAX Spider does the same. Both are pinned upstream add-ons.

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
