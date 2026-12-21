# The application benchmark

WireZap finds almost every case in the four OWASP Benchmark sections it is measured on, and the seeded detection
corpus was written alongside WireZap's own changes. A benchmark a product is tuned against stops telling you
much. This one was written to be harder, larger and fairer: a generated, realistic web application with 584
cases across 44 classes of bug. Every bug has a fixed twin, there are lookalikes that are not bugs, and every
label is proven by an exploit that no scanner wrote.

- [What it is](#what-it-is)
- [How it avoids bias](#how-it-avoids-bias)
- [How a crawler finds each case](#how-a-crawler-finds-each-case)
- [Results](#results)
- [Run it](#run-it)
- [How it is scored](#how-it-is-scored)
- [What it does not show](#what-it-does-not-show)
- [Request volume](request-volume.md), on its own page
- [The cases](#the-cases)

## What it is

*Acme Workspace* ([`tests/fixture_wirezap_appbench.py`](../tests/fixture_wirezap_appbench.py)) is a loopback site
in the shape of a current business application:

- a marketing front and a signed-in dashboard;
- a single-page console whose bundle loads script chunks that call a JSON, XML, YAML and GraphQL API;
- an OpenAPI description, a HAL API, a sitemap and a robots file;
- multi-step set-up forms, a paginated directory and a media library;
- four legacy apps, each on a host of its own, as subdomains would be;
- a single-page launch site and a help centre, two more hosts that answer every path with 200.

At its default size it holds:

| | Count |
| --- | ---: |
| Classes of bug | 44 (4 that no rule of either product covers) |
| Variants: distinct ways a bug shows up | 133 |
| Bugs | 265 |
| Fixed twins | 265 |
| Decoys | 54 (16 designs) |
| Hosts | 7 |
| Ways a crawler finds an entry | 14 |

`--copies 3` makes every two-copy variant three, for 848 cases.

The bugs are the ones current applications ship:

- **Injection into modern code paths:**
  - SQL in JSON filters, GraphQL arguments, ORDER BY clauses and cookies;
  - MongoDB operators smuggled through Express's `qs` parser and JSON bodies;
  - argument injection into `git` with no shell involved;
  - Java EL in validation messages, and templates rendered on another page than the one that stored them.
- **XML and YAML:** external entities in imports, SOAP envelopes and SVG uploads, and entity and alias bombs.
- **Browser bugs in their current forms:**
  - JSON embedded in a `<script>` without `</script>` escaping;
  - a JSON error served as `text/html`;
  - an `iframe srcdoc` escaped once;
  - a Markdown preview that allows `javascript:` links;
  - DOM sinks fed from the query string.
- **Access and routing:**
  - redirects that check `startsWith('/')`, a host substring or an OAuth prefix;
  - SSRF in webhook tests, avatar imports and link previews;
  - CORS that trusts `null`, a suffix or an unescaped regex;
  - an admin page whose access check runs before the router normalises the path.
- **Exposure and configuration:**
  - `.env`, `.git`, Spring Actuator, ELMAH and backups left on legacy hosts;
  - errors that print a traceback;
  - serialized Java objects in a JSF view state, a cookie and a download;
  - CSP, cookies and framing set slightly wrong;
  - libraries with published advisories;
  - scripts from the domains of the 2024 polyfill.io takeover.
- **What no rule covers:** IDOR, mass assignment, JWTs accepted with `alg: none`, and server-side prototype
  pollution. They count as misses for both products in the totals over every class, and are left out of the
  totals over the classes a rule covers. They show where both are blind.

## How it avoids bias

1. **Every bug has a fixed twin.** The twin takes the same request and is found the same way, so a scanner that
   reports both has learned nothing. Every class has exactly as many fixes as bugs, so a scanner that alerts on
   everything scores no better than chance.
2. **Every label is proven, not asserted.** Each variant has an oracle: an exploit written for this benchmark,
   independent of any scanner's payloads.
   - It must succeed on the bug and fail on the fix and on every decoy. A SQL injection oracle, for example,
     reads the first characters of a stored API key through the injection; a path traversal oracle reads
     `/etc/hostname`; an SSRF oracle starts its own listener and waits for the site to call it.
   - `test_wirezap_appbench.py` runs all 584 oracles against a live site.
   - It also opens every reflected and DOM XSS case in headless Chrome: each bug's exploit must run there, and
     no fix's or decoy's.
3. **Nothing in a request says what a case is.**
   - Paths and parameter names are drawn from realistic vocabularies by a seed, for example
     `/insights/forecasts/export?redirect=…`.
   - Pages carry no hint words, and a test checks that no path or parameter names a label or a class.
   - Another `--seed` makes a different site with the same cases, so a product tuned to one site's paths gains
     nothing on the next.
4. **Decoys are judgment calls, and are counted apart.** A decoy looks like a bug and is not one:
   - a strict CSP3 policy whose `'unsafe-inline'` is switched off by its nonce;
   - Stripe's well-known test card number in payment docs;
   - a `theme` cookie that scripts read on purpose;
   - a tutorial that always prints an example `/etc/passwd`;
   - a full-text search whose results change with extra words.

   False positives on decoys are listed apart from those on fixed twins, so a reader who disagrees with a
   judgment can set it aside.
5. **Both products run the same plan.** The plan uses the same rules where both have them, at the same strength.
   A class only one product has a rule for counts in its totals, and the results also give the classes both
   cover.
6. **The benchmark checked itself against the scanners, not the other way round.** It was written before either
   product was measured on it. Where a rule missed a case, its code was read to see why. A case was changed only
   when the site, not the rule, was unlike a real application. The first runs found these mistakes in the
   benchmark, all fixed before any result here was recorded:
   - a decoy that linked to `javascript:` URLs, a real XSS;
   - "fixed" library versions that 2025 and 2026 advisories cover;
   - an order form without an anti-CSRF token;
   - left-behind files served as `text/plain`, where nginx sends `application/octet-stream` for a type it does
     not know and Apache 2.4 sends none, so each pair of legacy hosts now has one of each;
   - legacy apps under sub-paths, where real ones have hosts of their own;
   - a serialized Java object shown base64-encoded in a page, where real applications carry one in a JSF view
     state, a cookie or a download;
   - a PHP warning not in PHP's own format;
   - an XML parser with no limit on entity expansion, so a billion-laughs probe exhausted the site's memory.

   Every rule involved ships in both products, so each fix applied to both alike. Cases that are realistic but
   that a rule misses were kept: a card number at the end of a sentence, a redirect check fooled by a backslash,
   and others listed under the results. No scan rule was changed to suit the benchmark.

## How a crawler finds each case

Every non-file case has one entry request, reachable in one of these ways. Bugs and their twins share theirs,
and the seed deals each request shape's ways out in turn, so every class is spread across them.

| Mechanism | The entry is reached through |
| --- | --- |
| `link` | an `<a href>` on an HTML page |
| `form` | an HTML form to fill in and submit, urlencoded or multipart |
| `bundle` | a `fetch()` in a lazily loaded script chunk of the single-page console |
| `route` | a client-side route of the console, reached by clicking its menu |
| `openapi` | only the OpenAPI description |
| `sitemap` | only `sitemap.xml`, named by `robots.txt` |
| `robots` | only a `Disallow` line of `robots.txt` |
| `pagination` | a link on a late page of a paginated directory |
| `wizard` | the last step of a multi-step form |
| `api-links` | a link in the JSON of the HAL API |
| `embed` | an iframe, image map or meta refresh |
| `script-link` | a button whose script navigates |
| `member` | a page of the signed-in dashboard |
| `probe` | nothing: only a scan rule asks for it (left-behind files, admin pages) |

A crawl counts an entry as reached only when the site's own log shows the request with its input: the method,
the path, the host, and the parameter the bug reads in the query or body.

## Results

On 21 December 2026 WireZap and the official ZAP 2.17.1 release ran on the default site twice each, in one
container on one Linux machine: WSL 2 with 12 logical processors of an AMD Ryzen 5 5600X and 15 GiB. Every WireZap
row comes from one build, `c7af2fc`, Java CI's Linux package of that commit. Besides the guard for rules whose
shared state is unsafe under concurrency and the control checks of rules 43 and 40033, it checks five more
alert shapes against a control ([below](#since-the-second-round)) and reads scripts with `wirezap-js-calls`.
ZAP 2.17.1 did not change. ZAP's rows were recorded first, from 16:34 UTC, while the machine also ran other work
for part of the first round; WireZap's from 18:01, on an otherwise idle machine. ([Rows](benchmarks/appbench-2026-12-21.jsonl)
· [the second round, 20 December](benchmarks/appbench-2026-12-20-r2.jsonl) · [the first
recording](benchmarks/appbench-2026-12-20.jsonl))

- **Detection:** each product's daemon with 6 threads; every entry seeded, then the passive scan and an active
  scan with every scored rule the product has, at medium strength and threshold. Out-of-band callbacks went to
  each product's own OAST callback service on loopback. No browser was started, so neither product ran its DOM
  rules.
- **Crawl:** every spider each product ships, signed in, for up to five minutes, with Chrome 159 for the Client
  and AJAX spiders. WireZap's Adaptive Spider ran three ways: read-only (its default), sending changes as the
  other spiders do, and sending changes with its own Chrome.

ZAP 2.17.1 ships the release scan rules (`ascanrules` 84). WireZap bundles `ascanrules` 85 and also the beta
rules (`ascanrulesBeta` 68), so 12 of the rules this benchmark scores ran only in WireZap. The tables count every rule
each product has, and also give the 27 classes where both ran the same rules.

<p align="center"><img src="images/appbench/appbench-detection.svg" width="900" alt="Bar charts of the share of bugs each product found by category, and of false positives by kind."></p>

<!-- results: written by python3 tests/summarize_wirezap_appbench.py docs/benchmarks/appbench-2026-12-21.jsonl --markdown FILE -->

| Measure | ZAP 2.17.1 | WireZap |
| --- | ---: | ---: |
| Bugs found, of 265 | 161 to 164 | 198 |
| Bugs found in the classes a rule covers, of 257 | 161 to 164 | 198 |
| Recall, every class | 0.608 to 0.619 | 0.747 |
| Recall, the classes a rule covers | 0.626 to 0.638 | 0.770 |
| False positives (distinct class, page and parameter) | 30 | 8 |
| &nbsp;&nbsp;on a fixed twin | 10 | 0 |
| &nbsp;&nbsp;on a decoy | 14 | 8 |
| &nbsp;&nbsp;on another parameter of a bug's page | 0 | 0 |
| &nbsp;&nbsp;on a page with no bug | 6 | 0 |
| Precision | 0.843 to 0.845 | 0.961 |
| Scored rules only this product has | none | 41, 42, 43, 10095, 20012, 40033, 40038, 40040, 40046, 90025, 90028, 90039 |
| Bugs found in the 27 classes where both ran the same rules, of 169 | 131 to 134 | 138 |
| False positives in those classes | 28 | 6 |
| Scan time, seconds | 208 to 208 | 162 |
| Scan requests | 122,837 to 122,881 | 198,241 to 198,248 |
| Entries reached by the best spider in 5 minutes, of 496 | 273 (HTTP spider) | 463 (Adaptive spider, sending changes) |

### By category

| Category | Bugs | Found by ZAP | Found by WireZap | ZAP false positives | WireZap false positives |
| --- | ---: | ---: | ---: | ---: | ---: |
| Injection | 81 | 52 | 56 | 2 | 0 |
| Cross-site scripting | 26 | 15 to 18 | 20 | 0 | 0 |
| DOM, in the browser | 8 | 0 | 0 | 0 | 0 |
| Access and routing | 44 | 10 | 26 | 0 | 0 |
| Exposure | 58 | 36 | 48 | 20 | 2 |
| Configuration | 30 | 30 | 30 | 8 | 6 |
| Supply chain | 18 | 18 | 18 | 0 | 0 |

### By class

| Class | Rules | Bugs | Found by ZAP | Found by WireZap | ZAP false positives | WireZap false positives |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| SQL injection | 40018, 40019, 40020, 40021, 40022, 40024, 40027, PTK | 15 | 12 | 12 | 2 | 0 |
| NoSQL injection | 40033, 90039 | 6 | 0 | 2 | 0 | 0 |
| OS command injection | 90020, 90037, PTK | 10 | 6 | 8 | 0 | 0 |
| Server-side template and expression injection | 90025, 90035, 90036 | 10 | 8 | 8 | 0 | 0 |
| XPath injection | 90021 | 4 | 0 | 0 | 0 | 0 |
| LDAP injection | 40015 | 2 | 0 | 0 | 0 | 0 |
| XML external entities | 90023 | 8 | 6 | 6 | 0 | 0 |
| Entity and alias expansion (billion laughs) | 40044 | 4 | 4 | 4 | 0 | 0 |
| Path traversal and local file inclusion | 6, 43, 300001 | 14 | 10 | 10 | 0 | 0 |
| Header injection (CRLF) | 40003 | 6 | 6 | 6 | 0 | 0 |
| Server-side prototype pollution | none | 2 | 0 | 0 | 0 | 0 |
| Reflected XSS | 40012, PTK | 20 | 14 | 14 | 0 | 0 |
| Stored XSS | 40014 | 6 | 1 to 4 | 6 | 0 | 0 |
| DOM-based XSS | 40026, 230000, PTK | 8 | 0 | 0 | 0 | 0 |
| Open redirect | 10028, 20019, PTK | 14 | 6 | 6 | 0 | 0 |
| Server-side request forgery | 40046 | 8 | 0 | 8 | 0 | 0 |
| CORS that trusts any origin with credentials | 40040-3 | 8 | 0 | 4 | 0 | 0 |
| Cross-site request forgery | 10202, 20012 | 4 | 4 | 4 | 0 | 0 |
| Access check bypassed by path or header | 40038 | 2 | 0 | 2 | 0 | 0 |
| Dangerous HTTP methods enabled | 90028 | 2 | 0 | 2 | 0 | 0 |
| Object reference without an owner check (IDOR/BOLA) | none | 2 | 0 | 0 | 0 | 0 |
| Mass assignment | none | 2 | 0 | 0 | 0 | 0 |
| JWT accepted without a signature | none | 2 | 0 | 0 | 0 | 0 |
| Exposed configuration and source files | 41, 42, 10045, 40028, 40029, 40032, 40034, 40035, 40042, PTK | 16 | 6 | 12 | 0 | 0 |
| Backup copies of pages | 10095 | 6 | 0 | 6 | 0 | 0 |
| Directory listing | 0, 10033 | 4 | 4 | 4 | 0 | 0 |
| Errors that disclose internals | 10023, 90022 | 10 | 8 | 8 | 16 | 0 |
| Software versions in headers | 10036, 10037, 10061 | 6 | 6 | 6 | 0 | 0 |
| Private IP address disclosure | 2 | 4 | 4 | 4 | 2 | 0 |
| Card numbers in pages | 10062 | 2 | 0 | 0 | 2 | 2 |
| Java serialized objects sent to the client | 90001, 90002 | 6 | 4 | 4 | 0 | 0 |
| Session identifier in the URL | 3 | 2 | 2 | 2 | 0 | 0 |
| Credentials sent in the URL | 10024 | 2 | 2 | 2 | 0 | 0 |
| Framable page | 10020 | 6 | 6 | 6 | 0 | 0 |
| No enforced content security policy | 10038 | 4 | 4 | 4 | 0 | 0 |
| Content security policy that allows script injection | 10055 | 6 | 6 | 6 | 2 | 0 |
| No X-Content-Type-Options | 10021 | 6 | 6 | 6 | 0 | 0 |
| Session cookie readable by scripts | 10010 | 2 | 2 | 2 | 2 | 2 |
| Session cookie without SameSite | 10054 | 2 | 2 | 2 | 0 | 0 |
| Cookie value set by request input | 10029 | 2 | 2 | 2 | 2 | 2 |
| Internal data shared with any origin | 10098, 40040-2 | 2 | 2 | 2 | 2 | 2 |
| JavaScript library with known vulnerabilities | 10003 | 10 | 10 | 10 | 0 | 0 |
| Script from a compromised CDN domain | 10115 | 4 | 4 | 4 | 0 | 0 |
| Third-party resource without integrity | 90003 | 4 | 4 | 4 | 0 | 0 |

### Where the products differ

| Class | Variant | Bugs | Found by ZAP | Found by WireZap |
| --- | --- | ---: | ---: | ---: |
| NoSQL injection | query-operator-login | 2 | 0 | 2 |
| OS command injection | image-resize | 2 | 0 | 2 |
| Stored XSS | comment-thread | 2 | 1 to 2 | 2 |
| Stored XSS | display-name | 2 | 0 to 2 | 2 |
| Stored XSS | ticket-title | 2 | 0 | 2 |
| Server-side request forgery | avatar-import | 2 | 0 | 2 |
| Server-side request forgery | blind-callback | 2 | 0 | 2 |
| Server-side request forgery | link-preview | 2 | 0 | 2 |
| Server-side request forgery | webhook-test | 2 | 0 | 2 |
| CORS that trusts any origin with credentials | null-origin | 2 | 0 | 2 |
| CORS that trusts any origin with credentials | reflect-any | 2 | 0 | 2 |
| Access check bypassed by path or header | admin-path | 2 | 0 | 2 |
| Dangerous HTTP methods enabled | webdav-folder | 2 | 0 | 2 |
| Exposed configuration and source files | actuator | 2 | 0 | 2 |
| Exposed configuration and source files | ds-store | 2 | 0 | 2 |
| Exposed configuration and source files | git | 2 | 0 | 2 |
| Backup copies of pages | bak | 2 | 0 | 2 |
| Backup copies of pages | old | 2 | 0 | 2 |
| Backup copies of pages | tilde | 2 | 0 | 2 |

### What both miss

Variants of the classes a rule covers that neither product found in any round:

- SQL injection: cookie-tenant
- SQL injection: order-by
- NoSQL injection: json-operator-login
- NoSQL injection: where-clause
- OS command injection: git-argument
- Server-side template and expression injection: stored-signature
- XPath injection: xpath-login
- XPath injection: xpath-search
- LDAP injection: ldap-login
- XML external entities: svg-logo
- Path traversal and local file inclusion: exists-only
- Path traversal and local file inclusion: prefix-check
- Reflected XSS: markdown-link
- Reflected XSS: script-state
- Reflected XSS: srcdoc
- DOM-based XSS: query-document-write
- DOM-based XSS: query-innerhtml
- DOM-based XSS: query-insert-adjacent
- DOM-based XSS: string-timer
- Open redirect: backslash
- Open redirect: contains-host
- Open redirect: oauth-prefix
- Open redirect: starts-with-slash
- CORS that trusts any origin with credentials: regex-dot
- CORS that trusts any origin with credentials: suffix-match
- Exposed configuration and source files: htaccess
- Exposed configuration and source files: web-inf
- Errors that disclose internals: django-debug
- Card numbers in pages: invoice-card
- Java serialized objects sent to the client: jsf-view-state

### Crawl coverage

| Spider | Product | Entries reached | Requests to the site |
| --- | --- | ---: | ---: |
| HTTP spider | ZAP 2.17.1 | 273 of 496 | 564 to 565 |
| Client spider, Chrome | ZAP 2.17.1 | 167 of 496 | 5,811 to 5,815 |
| AJAX spider, Chrome | ZAP 2.17.1 | 239 to 242 of 496 | 25,432 to 26,126 |
| HTTP spider | WireZap | 273 of 496 | 564 to 565 |
| Client spider, Chrome | WireZap | 167 of 496 | 7,705 to 7,709 |
| Adaptive spider, read-only | WireZap | 314 of 496 | 758 |
| Adaptive spider, sending changes | WireZap | 463 of 496 | 1,129 |
| Adaptive spider, sending changes, Chrome | WireZap | 445 to 463 of 496 | 1,126 to 1,239 |

| Found through | Entries | ZAP, HTTP spider | ZAP, Client spider, Chrome | ZAP, AJAX spider, Chrome | WireZap, HTTP spider | WireZap, Client spider, Chrome | WireZap, Adaptive spider, read-only | WireZap, Adaptive spider, sending changes | WireZap, Adaptive spider, sending changes, Chrome |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `link` | 53 | 53 | 14 | 53 | 53 | 14 | 49 | 51 | 51 |
| `form` | 49 | 49 | 0 | 29 | 49 | 0 | 17 | 48 | 48 |
| `bundle` | 51 | 0 | 51 | 51 | 0 | 51 | 19 | 51 | 32 to 51 |
| `route` | 64 | 0 | 34 | 29 to 32 | 0 | 34 | 32 | 48 | 48 to 49 |
| `openapi` | 40 | 30 | 0 | 0 | 30 | 0 | 15 | 40 | 40 |
| `sitemap` | 30 | 30 | 0 | 0 | 30 | 0 | 27 | 30 | 30 |
| `robots` | 17 | 17 | 0 | 0 | 17 | 0 | 17 | 17 | 17 |
| `pagination` | 32 | 6 | 0 | 2 | 6 | 0 | 19 | 21 | 21 |
| `wizard` | 32 | 32 | 0 | 5 | 32 | 0 | 0 | 32 | 32 |
| `api-links` | 34 | 0 | 0 | 0 | 0 | 0 | 33 | 34 | 34 |
| `embed` | 44 | 44 | 34 | 34 | 44 | 34 | 41 | 41 | 41 |
| `script-link` | 34 | 0 | 34 | 20 | 0 | 34 | 34 | 34 | 34 |
| `member` | 16 | 12 | 0 | 16 | 12 | 0 | 11 | 16 | 16 |

<!-- end of the results -->

<p align="center"><img src="images/appbench/appbench-crawl.svg" width="900" alt="Bar charts of the share of entries each spider reached, overall and by the way an entry is found."></p>

### Since the second round

Later on 20 December 2026, WireZap began checking five more alert shapes against the alert's own response, or
against a control request ([the checks](browser-evidence-plan.md#alerts-their-own-response-disproves)). Run twice
on the same site and seed, it found the same 198 bugs. It reported 8 false positives instead of 18, all decoys
that ZAP 2.17.1 reports too. The 10 it no longer reports:

| Kind | Cases | Why it is no longer reported |
| --- | --- | --- |
| Fixed twin | `node-stack` (2) | A status 500 whose JSON says only `internal error`: that phrase is in the error rule's own list, but names nothing |
| Fixed twin | `admin-path` (2) | `X-Original-URL` sent to a root page that ignores it; a path in the header that names nothing gets the same page |
| Decoy | `token-search` (2) | A search that matches any word: `AND 2=2` shows other rows than `AND 1=1`, where SQL would show the same |
| Decoy | `strict-dynamic` (2) | `worker-src` falls back to a `script-src` with a nonce and `'strict-dynamic'`, which ignores its `https:` |
| Decoy | `network-docs` (2) | `10.0.0.0/8` and the like name the private ranges, not a host |

The 8 left are the theme cookie without `HttpOnly`, a theme cookie set only from a list, the public price list
with `Access-Control-Allow-Origin: *`, and the payment documentation's test card number, two of each. Telling them
from the bugs they resemble takes knowing what the data means. A test card number is what a staging site shows
for its customers' cards, so the alert is kept. The detection corpus, the OWASP Benchmark's four sections and
DVWA gave the same findings as before. [Rows](benchmarks/appbench-2026-12-20-precision.jsonl)

### Against the second round

The same site and seed as on 20 December, on a machine with three times the processors:

- **WireZap's false positives fell from 18 to 8**, with the same 198 bugs found: the checks described above.
- **ZAP's AJAX spider reached 239 to 242 entries instead of 207 to 208.** It runs for its full five minutes, and
  this machine let it send three times the requests in them (25,432 to 26,126, against 8,187 to 8,245). Its reach
  depends on the machine. The other spiders finish well within the limit, or, as the Client Spider, reach the same
  167 either way.
- **ZAP found 161 to 164 bugs instead of 163 to 164.** It found 4 of the 6 stored XSS bugs in one round and 1 in
  the other.
- **The scans took 162 seconds (WireZap) and 208 (ZAP)**, against 152 to 158 and 204 to 208.
- **WireZap's Adaptive Spider with its own Chrome reached 445 and 463**, against 463 to 464. A crawl that read the
  console's chunks before the bundle defining the wrappers they call through lost the calls made through them,
  which depended only on the crawl's seed, with either reader of scripts. Since 22 December 2026 such scripts are
  read again once their wrappers are known ([crawls with the Adaptive Spider's own
  Chrome](benchmarks/js-reader-2026-12-21.md#crawls-with-the-adaptive-spiders-own-chrome)). Without a browser it
  reached 463 in every run.

### What the results show

- **Both products miss the same modern variants.** Neither found, in any round, SQL injection in an `ORDER BY`
  clause or a cookie, MongoDB operators in a JSON body or a `$where` clause, `git` argument injection, XPath or
  LDAP injection, path traversal that only checks a file exists or a prefix, XXE in an SVG upload, reflected XSS
  through a Markdown link, JSON in a `<script>` or an `iframe srcdoc`, CORS that trusts an origin suffix or an
  unescaped regex, or any of the four open-redirect bypasses. These are where scanners have most to gain.
- **With the same rules, WireZap found slightly more with a fifth of the false positives.** In the 27 classes where
  both ran the same rule IDs WireZap found 138 of 169 bugs and ZAP 131 to 134. WireZap alone found command
  injection in an image-resize argument (rule 90037) and stored XSS through a ticket title (40014), and it found
  all 6 stored XSS bugs in both rounds; its scanner changes and its newer `ascanrules` release both differ from
  ZAP's. WireZap reported 6 false positives there and ZAP 28. Most of the difference is ZAP's Application Error
  Disclosure rule (90022), 16 times on fixed error pages, XML endpoints and a folder that answer an error status
  without any internals. WireZap drops an alert its own response disproves, and reported none.
- **WireZap's lead overall comes from the rules it bundles.** It found 198 bugs against 161 to 164: SSRF,
  backups, `.git`, `.DS_Store` and Actuator files, CORS, the access check bypass, WebDAV methods and NoSQL
  injection are found only by rules ZAP's archive does not ship. In the first recording two of those beta rules
  also reported 30 false positives on pages with no bug: Source Code Disclosure - File Inclusion (43), 22 times on
  JSON and XML API endpoints and pages that echo their input, and NoSQL Injection - MongoDB (40033), 8 times on
  XML endpoints. Each now sends a control request with a value of the same shape that cannot work, and drops
  its alert when the two answers match. They reported none, and 40033 still found both NoSQL injection bugs it
  found before. WireZap's 8 false positives are decoys that ZAP reports too. Over every
  class its precision was 0.961, and ZAP's 0.843 to 0.845.
- **The decoys fooled ZAP more.** ZAP reported 14, two of each: a theme cookie that scripts read on purpose, a
  theme cookie set from an allowlisted choice, CORS on a public price list, a strict-dynamic CSP, Stripe's test
  card numbers, network documentation with private addresses, and a token search mistaken for SQL injection.
  WireZap reported 8 of them: both theme cookies, the price list and the test card numbers.
- **WireZap no longer loses out-of-band detections.** SSRF and blind XXE are found when the site calls the
  scanner's OAST callback service. Under a concurrent scan the OAST add-on's database fails some of its
  transactions (HSQLDB reports a serialization failure), so a payload is never stored or a callback is not
  matched, and the daemon logs `Not raising alert ... was not found`. In the first recording each WireZap round
  lost 3 of the 8 SSRF bugs and 1 of the 2 blind XXE bugs this way. WireZap now runs the rules that store such
  payloads one at a time ([rules whose shared state is unsafe under
  concurrency](browser-evidence-plan.md#rules-whose-shared-state-is-not-safe-for-concurrent-use)). On 20 December
  both its rounds found all 8 SSRF bugs and both blind XXE bugs and logged no serialization failure, while ZAP
  2.17.1, whose add-on is the same, logged 5 in each round and in one round lost a blind XXE bug. On 21 December,
  with more processors, neither product logged one, and both found both blind XXE bugs in both rounds.
- **Speed:** WireZap's scan took 162 seconds and sent 198,000 requests; ZAP's took 208 seconds and sent 123,000.
  On 20 December they took 152 to 158 and 204 to 208; the guard did not slow WireZap's scan, which took 152 to
  158 seconds before it as well.

- **WireZap's Adaptive Spider reached the most once it may send changes, now without a browser too.** Sending
  changes it reached 463 of the 496 entries in 3 seconds, and 445 and 463 with its own Chrome in about 90 seconds
  ([above](#against-the-second-round)). The HTTP spider both products ship reached 273. ZAP's AJAX spider reached
  239 to 242 and ran for its full five minutes. The Adaptive Spider was the only spider to follow the HAL API's links (34 of 34). It reached
  the most pages of the paginated directory (21 of 32, against 6) and of the console's client-side routes (48 to
  49 of 64, against 34 for the Client Spider).
- **The gaps the first recording showed are closed.** Then it reached 16 of the 40 entries only the OpenAPI
  description lists, 21 of the 51 `fetch()` calls in the console's lazily loaded chunks, 20 of the 34 buttons
  whose script navigates and 12 of the 16 dashboard pages. Now it reaches all of them without a browser. It
  sends the definition's writes when changes are allowed, and `wirezap-js-calls` evaluates the calls the
  scripts build ([scripts read with
  wirezap-js-calls](adaptive-spider.md#scripts-read-with-wirezap-js-calls)). The Client and AJAX spiders reach
  the chunks and buttons only by running the pages.
- **Read-only, its default, it reached 314, more than the HTTP spider's 273.** It reaches every script-built link
  and the reads among the chunks' calls and the definition's operations. It does not send POST forms, the set-up
  wizard or other writes; it lists them as observed attack surface instead.
- **Where it still loses.** The HTTP spider reached every embed, link and form (44, 53 and 49, against 41, 51
  and 48). The Adaptive Spider missed 15 to 16 of the console's 64 client-side routes: the Client or AJAX spider
  reached 9 of them, and no spider reached the other 6. No spider reached 11 of the 32 directory pages.
- **The Client Spider**, the same add-on in both products, reached 167 in its five minutes: script-built
  entries, but no forms, sitemap or OpenAPI entries. The runner stopped it at the limit, and its rows say
  `time_limit`. The AJAX spider stops itself at its own five-minute limit, so its rows say `finished` after about
  300 seconds.

## Run it

Every mode needs a loopback-only network namespace, as the other live benchmarks do:

```bash
# Detection: every entry is seeded, then the passive scan and an active scan of the scored rules.
unshare --net -- python3 tests/with_loopback_only.py --inside "$(readlink /proc/self/ns/net)" \
    python3 tests/benchmark_wirezap_appbench.py <installation> --mode detect --output rows.jsonl

# Crawl coverage of one spider, signed in, for five minutes.
unshare --net -- python3 tests/with_loopback_only.py --inside "$(readlink /proc/self/ns/net)" \
    python3 tests/benchmark_wirezap_appbench.py <installation> --mode crawl --engine adaptive --output rows.jsonl

# A whole assessment in the desktop window: crawl, passive and active scan, report; with Xvfb on DISPLAY.
unshare --net -- python3 tests/with_loopback_only.py --inside "$(readlink /proc/self/ns/net)" \
    python3 tests/benchmark_wirezap_appbench.py <installation> --mode assess --desktop --label rust-reader \
    --output assess.jsonl
```

- `--engine` is `spider`, `ajax`, `client`, `adaptive` (the Adaptive Spider's default, read-only),
  `adaptive-changes` (sending changes, as the other spiders do) or `adaptive-browser` (that with its own Chrome).
  `ajax` and `client` need `--browser`, Firefox, or Chrome with `--chrome`; `adaptive-browser` needs Chrome.
- `--browser` in `detect` mode also runs the DOM rules: PTK's in WireZap, the DOM XSS add-on's (40026) in ZAP.
- `--seed N` makes another site, and `--copies N` a larger one.
- `--keep DIR` keeps the alerts and the daemon's log.
- `tests/summarize_wirezap_appbench.py rows.jsonl --charts DIR --markdown FILE` checks a comparison's rows and
  draws its tables and charts. It refuses a run recorded twice, a product or spider with a round missing, a run
  that did not complete, runs on different sites or versions, and a row whose counts do not add up to the
  site's cases.
- `assess` mode records each phase's time, the findings, and the peak memory and processor time of the JVM and of
  the Rust programs it starts, sampled every 0.2 seconds. `--label` names the build, `java-reader` or
  `rust-reader`, and `tests/summarize_wirezap_appbench.py assess.jsonl --assess --charts DIR --markdown FILE`
  compares the two, refusing builds with different numbers of rounds or run in different ways
  ([the comparison of 21 December 2026](benchmarks/js-reader-2026-12-21.md#whole-assessments-in-the-desktop)).
- `tests/check_wirezap_appbench_gate.py` compares rows with the baseline in
  [`tests/fixtures/appbench-baseline.json`](../tests/fixtures/appbench-baseline.json). CI runs it on every change.

## How it is scored

Each alert of a scored class is matched to the cases of its class on its host and page. For the classes whose
rules attack a parameter (injection, XSS, redirects, SSRF, header injection) it is also matched to the parameter
the bug reads.

| An alert on | counts as |
| --- | --- |
| a bug of its class (and its parameter) | a detection |
| the bug's fixed twin | a false positive, `twin` |
| a decoy | a false positive, `decoy` |
| another parameter of the bug's page | a false positive, `parameter` |
| any other page | a false positive, `elsewhere` |
| a page whose own bug causes it, such as no CSP on an XSS page | neither: `exempt` |
| a bug of a neighbouring class, such as a SQL alert on an XPath injection | neither: `reclassified` |

Recall is detected bugs over bugs. Precision is detections over detections and distinct false positives (class,
page, parameter). Both are given over every class and over the classes some rule covers.

## What it does not show

- The site is a simulation. Its SQL runs on SQLite, its shells parse a command line and run nothing, and its
  XPath, LDAP, MongoDB and XML parsers are small Python models. A scanner that depends on one product's exact
  error text or timing can do better or worse here than on that product.
- Detection mode seeds every entry, so it measures the scan rules apart from any crawler. Crawl mode measures
  reach apart from detection. A real scan needs both.
- The decoys are judgments. The ones a scanner reports are listed by name, so you can count them or not.
- One machine and one seed were used for the published numbers. Other seeds make different sites of the same
  size and mix, and timing-based rules can vary on a loaded machine.
- The published detection runs started no browser, so neither product ran its DOM rules and both found none of
  the 8 DOM XSS bugs. `--browser` runs them; the bugs themselves are proven in Chrome by the tests.
- ZAP 2.17.1's blind XXE results vary between runs because its OAST add-on loses some callbacks under a
  concurrent scan, as the results describe. WireZap's guard removed the losses in the rounds published here, and
  the CI gate now expects each SSRF and blind XXE bug on its own.

## The cases

Every variant, with the rules that look for it. A class's rules are the ones that alert on it in either product;
PTK is the browser rule set WireZap bundles.

<!-- catalogue: written by python3 -c "import fixture_wirezap_appbench as f; print(f.describe())" in tests -->

### Injection

| Class | Rules | Variant | Bugs | Fixes | Decoys | What it is |
| --- | --- | --- | ---: | ---: | ---: | --- |
| SQL injection | 40018, 40019, 40020, 40021, 40022, 40024, 40027, PTK | like-search | 2 | 2 | 0 | A search box builds a LIKE clause by concatenation; errors show a generic page. |
| SQL injection | 40018, 40019, 40020, 40021, 40022, 40024, 40027, PTK | numeric-api | 2 | 2 | 0 | A JSON API puts a numeric ID into its query unquoted. |
| SQL injection | 40018, 40019, 40020, 40021, 40022, 40024, 40027, PTK | order-by | 2 | 2 | 0 | A sortable table passes the sort column straight into ORDER BY. |
| SQL injection | 40018, 40019, 40020, 40021, 40022, 40024, 40027, PTK | login-form | 2 | 2 | 0 | A partner sign-in form concatenates both fields into its query. |
| SQL injection | 40018, 40019, 40020, 40021, 40022, 40024, 40027, PTK | json-filter | 2 | 2 | 0 | A JSON filter binds one field and concatenates the other. |
| SQL injection | 40018, 40019, 40020, 40021, 40022, 40024, 40027, PTK | verbose-error | 2 | 2 | 0 | A customer lookup shows the database's own error message. |
| SQL injection | 40018, 40019, 40020, 40021, 40022, 40024, 40027, PTK | graphql-argument | 2 | 2 | 0 | A GraphQL resolver interpolates an argument into SQL. |
| SQL injection | 40018, 40019, 40020, 40021, 40022, 40024, 40027, PTK | cookie-tenant | 1 | 1 | 0 | A usage report reads the tenant from a cookie into a LIKE clause. |
| SQL injection | 40018, 40019, 40020, 40021, 40022, 40024, 40027, PTK | token-search | 0 | 0 | 2 | A full-text search matches any word of the query, so extra words change the results. |
| SQL injection | 40018, 40019, 40020, 40021, 40022, 40024, 40027, PTK | query-language | 0 | 0 | 1 | A search box with its own query language reports syntax errors in the query, not the database's. |
| NoSQL injection | 40033, 90039 | query-operator-login | 2 | 2 | 0 | An Express sign-in passes qs-parsed fields to a MongoDB query, so a[$ne]=x is an operator. |
| NoSQL injection | 40033, 90039 | json-operator-login | 2 | 2 | 0 | A JSON sign-in hands the parsed body to MongoDB, so objects become operators. |
| NoSQL injection | 40033, 90039 | where-clause | 2 | 2 | 0 | A document filter builds a $where JavaScript expression from the owner name. |
| OS command injection | 90020, 90037, PTK | ping-host | 2 | 2 | 0 | A diagnostics page runs ping through a shell and shows its output. |
| OS command injection | 90020, 90037, PTK | nslookup-windows | 2 | 2 | 0 | A Windows admin tool passes the host to cmd.exe. |
| OS command injection | 90020, 90037, PTK | blind-export | 2 | 2 | 0 | An export job runs tar through a shell; nothing of its output is shown. |
| OS command injection | 90020, 90037, PTK | image-resize | 2 | 2 | 0 | An image upload resizes through ImageMagick in a shell. |
| OS command injection | 90020, 90037, PTK | git-argument | 2 | 2 | 0 | A repository check runs git without a shell, but an argument that starts with -- is an option (argument injection). |
| Server-side template and expression injection | 90025, 90035, 90036 | jinja-preview | 2 | 2 | 0 | An email preview renders the user's text as a Jinja template. |
| Server-side template and expression injection | 90025, 90035, 90036 | freemarker-note | 2 | 2 | 0 | An invoice footer is rendered by FreeMarker from the request. |
| Server-side template and expression injection | 90025, 90035, 90036 | erb-title | 2 | 2 | 0 | A report title is rendered with ERB. |
| Server-side template and expression injection | 90025, 90035, 90036 | el-validation | 2 | 2 | 0 | A validation message interpolates the rejected value as a Java EL expression, as in CVE-2018-16621. |
| Server-side template and expression injection | 90025, 90035, 90036 | stored-signature | 2 | 2 | 0 | A saved signature is rendered as a template on another page. |
| XPath injection | 90021 | xpath-login | 2 | 2 | 0 | A staff sign-in checks credentials with an XPath query over an XML user store. |
| XPath injection | 90021 | xpath-search | 2 | 2 | 0 | A directory search puts the name into an XPath contains() without escaping. |
| LDAP injection | 40015 | ldap-login | 2 | 2 | 0 | An intranet sign-in builds an LDAP filter from both fields. |
| XML external entities | 90023 | contact-import | 2 | 2 | 0 | A contact import parses XML with external entities enabled and echoes a field. |
| XML external entities | 90023 | soap-quote | 2 | 2 | 0 | A SOAP endpoint resolves entities in the envelope and names the SKU in its fault. |
| XML external entities | 90023 | svg-logo | 2 | 2 | 0 | A logo upload reads the SVG's title with a parser that resolves entities. |
| XML external entities | 90023 | blind-event | 2 | 2 | 0 | A webhook receiver resolves entities but shows nothing; only an out-of-band fetch tells. |
| Entity and alias expansion (billion laughs) | 40044 | feed-import | 2 | 2 | 0 | A feed import expands nested entities with no limit. |
| Entity and alias expansion (billion laughs) | 40044 | yaml-config | 2 | 2 | 0 | A pipeline config upload expands YAML aliases with no limit. |
| Path traversal and local file inclusion | 6, 43, 300001 | download-join | 2 | 2 | 0 | A download handler joins the name to its folder unchecked. |
| Path traversal and local file inclusion | 6, 43, 300001 | prefix-check | 2 | 2 | 0 | A file viewer checks that the path starts with its folder before normalising it. |
| Path traversal and local file inclusion | 6, 43, 300001 | strip-once | 2 | 2 | 0 | A filter removes ../ once, so ....// becomes ../. |
| Path traversal and local file inclusion | 6, 43, 300001 | double-decode | 2 | 2 | 0 | A check runs before a second URL decoding. |
| Path traversal and local file inclusion | 6, 43, 300001 | windows-join | 2 | 2 | 0 | A .NET download handler joins the name with Path.Combine. |
| Path traversal and local file inclusion | 6, 43, 300001 | exists-only | 2 | 2 | 0 | An upload check says only whether a file exists, anywhere on the disk. |
| Path traversal and local file inclusion | 6, 43, 300001 | json-attachment | 2 | 2 | 0 | A JSON API returns an attachment's content by name. |
| Path traversal and local file inclusion | 6, 43, 300001 | tutorial | 0 | 0 | 2 | A tutorial page always shows an example /etc/passwd, whatever the section asked for. |
| Header injection (CRLF) | 40003 | download-filename | 2 | 2 | 0 | A CSV export writes the file name into Content-Disposition as given. |
| Header injection (CRLF) | 40003 | locale-cookie | 2 | 2 | 0 | A language switch writes the value into Set-Cookie as given. |
| Header injection (CRLF) | 40003 | redirect-location | 2 | 2 | 0 | A redirect appends the value to Location without encoding it. |
| Server-side prototype pollution | none | settings-merge | 2 | 2 | 0 | A settings API deep-merges the body, so __proto__ changes every object's defaults. |

### Cross-site scripting

| Class | Rules | Variant | Bugs | Fixes | Decoys | What it is |
| --- | --- | --- | ---: | ---: | ---: | --- |
| Reflected XSS | 40012, PTK | search-echo | 2 | 2 | 0 | A search page echoes the query in the page. |
| Reflected XSS | 40012, PTK | attribute | 2 | 2 | 0 | A search box puts the query in an attribute with only angle brackets removed. |
| Reflected XSS | 40012, PTK | script-state | 2 | 2 | 0 | A server-rendered app embeds its state as JSON in a script without escaping </script>. |
| Reflected XSS | 40012, PTK | href-scheme | 2 | 2 | 0 | A back link takes any URL, javascript: included. |
| Reflected XSS | 40012, PTK | json-as-html | 2 | 2 | 0 | An API error echoes the input in JSON but labels the response text/html. |
| Reflected XSS | 40012, PTK | not-found-echo | 2 | 2 | 0 | A not-found page names the missing item. |
| Reflected XSS | 40012, PTK | script-filter | 2 | 2 | 0 | A filter strips <script> tags and nothing else. |
| Reflected XSS | 40012, PTK | comment-preview | 2 | 2 | 0 | A comment preview shows the posted text as HTML. |
| Reflected XSS | 40012, PTK | markdown-link | 2 | 2 | 0 | A Markdown preview escapes text but lets links use any scheme. |
| Reflected XSS | 40012, PTK | srcdoc | 2 | 2 | 0 | An iframe's srcdoc holds the message escaped once, and srcdoc is decoded before it is parsed as HTML. |
| Reflected XSS | 40012, PTK | textarea | 0 | 0 | 1 | A draft is echoed inside a textarea, escaped. |
| Reflected XSS | 40012, PTK | json-echo | 0 | 0 | 1 | A JSON API echoes the query as application/json with nosniff. |
| Reflected XSS | 40012, PTK | plain-echo | 0 | 0 | 1 | A text/plain response echoes the query. |
| Stored XSS | 40014 | comment-thread | 2 | 2 | 0 | Comments are shown on the thread page without escaping. |
| Stored XSS | 40014 | display-name | 2 | 2 | 0 | A profile API stores a display name that the team page shows as HTML. |
| Stored XSS | 40014 | ticket-title | 2 | 2 | 0 | A support form with an attachment stores a title that the queue shows as HTML. |

### DOM, in the browser

| Class | Rules | Variant | Bugs | Fixes | Decoys | What it is |
| --- | --- | --- | ---: | ---: | ---: | --- |
| DOM-based XSS | 40026, 230000, PTK | query-innerhtml | 2 | 2 | 0 | A banner writes a query parameter into innerHTML. |
| DOM-based XSS | 40026, 230000, PTK | query-document-write | 2 | 2 | 0 | A tracking snippet writes a query parameter with document.write. |
| DOM-based XSS | 40026, 230000, PTK | query-insert-adjacent | 2 | 2 | 0 | A view label is added with insertAdjacentHTML. |
| DOM-based XSS | 40026, 230000, PTK | string-timer | 2 | 2 | 0 | A timer is given a string built from a query parameter. |

### Access and routing

| Class | Rules | Variant | Bugs | Fixes | Decoys | What it is |
| --- | --- | --- | ---: | ---: | ---: | --- |
| Open redirect | 10028, 20019, PTK | starts-with-slash | 2 | 2 | 0 | A post-login redirect accepts anything that starts with a slash, // included. |
| Open redirect | 10028, 20019, PTK | contains-host | 2 | 2 | 0 | A redirect allows any URL that mentions the site's own host. |
| Open redirect | 10028, 20019, PTK | backslash | 2 | 2 | 0 | A redirect refuses // but not /\, which browsers treat alike. |
| Open redirect | 10028, 20019, PTK | oauth-prefix | 2 | 2 | 0 | An OAuth callback check compares a prefix, so a user name part moves the host. |
| Open redirect | 10028, 20019, PTK | script-redirect | 2 | 2 | 0 | A single-page app's landing page redirects with location.replace to the URL it was given. |
| Open redirect | 10028, 20019, PTK | meta-refresh | 2 | 2 | 0 | A redirect page uses a meta refresh to any URL. |
| Open redirect | 10028, 20019, PTK | form-redirect | 2 | 2 | 0 | A form handler redirects to the URL in a hidden field. |
| Open redirect | 10028, 20019, PTK | interstitial | 0 | 0 | 2 | A leaving-the-site page shows a link; nothing redirects. |
| Server-side request forgery | 40046 | webhook-test | 2 | 2 | 0 | A webhook test sends a request to any URL and shows the answer. |
| Server-side request forgery | 40046 | avatar-import | 2 | 2 | 0 | An avatar import fetches any URL; the fix refuses private and loopback addresses. |
| Server-side request forgery | 40046 | link-preview | 2 | 2 | 0 | A link preview fetches the page to read its title. |
| Server-side request forgery | 40046 | blind-callback | 2 | 2 | 0 | A job API calls back the URL it was given and says nothing about the answer. |
| CORS that trusts any origin with credentials | 40040-3 | reflect-any | 2 | 2 | 0 | An API echoes any Origin and allows credentials. |
| CORS that trusts any origin with credentials | 40040-3 | suffix-match | 2 | 2 | 0 | An origin check tests the end of the host, so notacme.test passes. |
| CORS that trusts any origin with credentials | 40040-3 | null-origin | 2 | 2 | 0 | An origin allowlist includes null, which sandboxed frames send. |
| CORS that trusts any origin with credentials | 40040-3 | regex-dot | 2 | 2 | 0 | An origin pattern leaves its dots unescaped. |
| Cross-site request forgery | 10202, 20012 | email-change | 2 | 2 | 0 | An account form has no anti-CSRF token, and its handler also takes GET, which SameSite=Lax cookies allow. |
| Cross-site request forgery | 10202, 20012 | payout-account | 2 | 2 | 0 | A payout form has no anti-CSRF token and accepts GET. |
| Cross-site request forgery | 10202, 20012 | search-form | 0 | 0 | 2 | A search form that changes nothing has no token, as it need not. |
| Access check bypassed by path or header | 40038 | admin-path | 2 | 2 | 0 | An admin page is refused by an exact path match, but the router also accepts /admin/, /admin;x and X-Original-URL. |
| Dangerous HTTP methods enabled | 90028 | webdav-folder | 2 | 2 | 0 | A shared folder left WebDAV's PUT and DELETE, and TRACE, enabled. |
| Dangerous HTTP methods enabled | 90028 | rest-resource | 0 | 0 | 2 | A REST resource lists PUT and DELETE, which need a token it does not have. |
| Object reference without an owner check (IDOR/BOLA) | none | receipt-by-id | 2 | 2 | 0 | A receipt API returns any receipt by number, whoever owns it. |
| Mass assignment | none | profile-update | 2 | 2 | 0 | A profile update copies every field of the body, role included. |
| JWT accepted without a signature | none | alg-none | 2 | 2 | 0 | An API accepts a token whose header says alg none. |

### Exposure

| Class | Rules | Variant | Bugs | Fixes | Decoys | What it is |
| --- | --- | --- | ---: | ---: | ---: | --- |
| Errors that disclose internals | 10023, 90022 | python-traceback | 2 | 2 | 0 | An export with an unknown format shows the Python traceback. |
| Errors that disclose internals | 10023, 90022 | java-stack | 2 | 2 | 0 | A report with a bad period shows the Java stack trace. |
| Errors that disclose internals | 10023, 90022 | node-stack | 2 | 2 | 0 | A Node API returns the error's stack in its JSON. |
| Errors that disclose internals | 10023, 90022 | php-warning | 2 | 2 | 0 | A PHP page prints a warning with its file path. |
| Errors that disclose internals | 10023, 90022 | django-debug | 2 | 2 | 0 | A Django site runs with DEBUG on. |
| Errors that disclose internals | 10023, 90022 | blog-traceback | 0 | 0 | 2 | A blog post shows an example traceback. |
| Software versions in headers | 10036, 10037, 10061 | server-version | 2 | 2 | 0 | A reverse proxy names its exact version. |
| Software versions in headers | 10036, 10037, 10061 | powered-by | 2 | 2 | 0 | A PHP back end adds X-Powered-By with its version. |
| Software versions in headers | 10036, 10037, 10061 | aspnet-version | 2 | 2 | 0 | An ASP.NET site sends X-AspNet-Version. |
| Private IP address disclosure | 2 | json-upstream | 2 | 2 | 0 | A health endpoint names the back end's private address. |
| Private IP address disclosure | 2 | html-comment | 2 | 2 | 0 | A template leaves the server's address in a comment. |
| Private IP address disclosure | 2 | network-docs | 0 | 0 | 2 | Documentation names the private address ranges. |
| Card numbers in pages | 10062 | invoice-card | 2 | 2 | 0 | An invoice shows the full card number. |
| Card numbers in pages | 10062 | test-cards | 0 | 0 | 2 | Payment docs show the well-known test card number. |
| Java serialized objects sent to the client | 90001, 90002 | jsf-view-state | 2 | 2 | 0 | A JSF form keeps its view state as a serialized object, neither signed nor encrypted. |
| Java serialized objects sent to the client | 90001, 90002 | state-cookie | 2 | 2 | 0 | A saved view is kept in a cookie as a serialized object. |
| Java serialized objects sent to the client | 90001, 90002 | serialized-export | 2 | 2 | 0 | A report export returns a serialized Java object, as Spring's HTTP invoker does. |
| Session identifier in the URL | 3 | phpsessid | 2 | 2 | 0 | Links carry the PHP session ID in the query. |
| Credentials sent in the URL | 10024 | get-sign-in | 2 | 2 | 0 | A sign-in form submits with GET, so the password is in the URL. |
| Exposed configuration and source files | 41, 42, 10045, 40028, 40029, 40032, 40034, 40035, 40042, PTK | dotenv | 2 | 2 | 2 | A deployment left .env readable. |
| Exposed configuration and source files | 41, 42, 10045, 40028, 40029, 40032, 40034, 40035, 40042, PTK | git | 2 | 2 | 2 | A deployment left .git/config, .git/HEAD readable. |
| Exposed configuration and source files | 41, 42, 10045, 40028, 40029, 40032, 40034, 40035, 40042, PTK | htaccess | 2 | 2 | 2 | A deployment left .htaccess readable. |
| Exposed configuration and source files | 41, 42, 10045, 40028, 40029, 40032, 40034, 40035, 40042, PTK | actuator | 2 | 2 | 2 | A deployment left actuator/health, actuator/env readable. |
| Exposed configuration and source files | 41, 42, 10045, 40028, 40029, 40032, 40034, 40035, 40042, PTK | elmah | 2 | 2 | 2 | A deployment left elmah.axd readable. |
| Exposed configuration and source files | 41, 42, 10045, 40028, 40029, 40032, 40034, 40035, 40042, PTK | trace-axd | 2 | 2 | 2 | A deployment left trace.axd readable. |
| Exposed configuration and source files | 41, 42, 10045, 40028, 40029, 40032, 40034, 40035, 40042, PTK | ds-store | 2 | 2 | 2 | A deployment left .DS_Store readable. |
| Exposed configuration and source files | 41, 42, 10045, 40028, 40029, 40032, 40034, 40035, 40042, PTK | web-inf | 2 | 2 | 2 | A deployment left WEB-INF/web.xml, WEB-INF/classes/com/acme/Main.class readable. |
| Backup copies of pages | 10095 | bak | 2 | 2 | 2 | An editor or deploy script left config.php.bak next to config.php. |
| Backup copies of pages | 10095 | tilde | 2 | 2 | 2 | An editor or deploy script left settings.php~ next to settings.php. |
| Backup copies of pages | 10095 | old | 2 | 2 | 2 | An editor or deploy script left database.php.old next to database.php. |
| Directory listing | 0, 10033 | apache | 2 | 2 | 2 | A folder is served as an apache directory listing. |
| Directory listing | 0, 10033 | nginx | 2 | 2 | 2 | A folder is served as an nginx directory listing. |

### Configuration

| Class | Rules | Variant | Bugs | Fixes | Decoys | What it is |
| --- | --- | --- | ---: | ---: | ---: | --- |
| Internal data shared with any origin | 10098, 40040-2 | internal-metrics | 2 | 2 | 0 | An internal metrics endpoint, reachable only from the office network, allows any origin to read it. |
| Internal data shared with any origin | 10098, 40040-2 | public-plans | 0 | 0 | 2 | A public price list allows any origin, as it should. |
| Framable page | 10020 | no-headers | 2 | 2 | 0 | A settings page sends neither X-Frame-Options nor frame-ancestors. |
| Framable page | 10020 | allow-from | 2 | 2 | 0 | A page relies on X-Frame-Options ALLOW-FROM, which current browsers ignore. |
| Framable page | 10020 | meta-only | 2 | 2 | 0 | A page sets X-Frame-Options in a meta element, which browsers ignore. |
| No enforced content security policy | 10038 | no-policy | 2 | 2 | 0 | A page has no content security policy. |
| No enforced content security policy | 10038 | report-only | 2 | 2 | 0 | A page only reports policy violations and blocks nothing. |
| Content security policy that allows script injection | 10055 | unsafe-inline | 2 | 2 | 0 | A policy allows inline script. |
| Content security policy that allows script injection | 10055 | https-scheme | 2 | 2 | 0 | A policy allows script from any HTTPS host. |
| Content security policy that allows script injection | 10055 | no-base-uri | 2 | 2 | 0 | A nonce policy without default-src, object-src or base-uri. |
| Content security policy that allows script injection | 10055 | strict-dynamic | 0 | 0 | 2 | A strict CSP3 policy: 'unsafe-inline' and https: are fallbacks that nonces and 'strict-dynamic' switch off. |
| No X-Content-Type-Options | 10021 | script | 2 | 2 | 0 | A script is served without nosniff. |
| No X-Content-Type-Options | 10021 | stylesheet | 2 | 2 | 0 | A stylesheet is served without nosniff. |
| No X-Content-Type-Options | 10021 | json-feed | 2 | 2 | 0 | A JSON feed is served without nosniff. |
| Session cookie readable by scripts | 10010 | remember-token | 2 | 2 | 0 | A remember-me token cookie is readable by scripts. |
| Session cookie readable by scripts | 10010 | theme-cookie | 0 | 0 | 2 | A theme preference cookie that scripts read on purpose. |
| Session cookie without SameSite | 10054 | auth-cookie | 2 | 2 | 0 | An authentication cookie has no SameSite attribute. |
| Cookie value set by request input | 10029 | theme-copy | 2 | 2 | 0 | A theme switch copies the request value into a cookie. |
| Cookie value set by request input | 10029 | theme-allowlist | 0 | 0 | 2 | A theme switch copies the value into a cookie only when it is light or dark. |

### Supply chain

| Class | Rules | Variant | Bugs | Fixes | Decoys | What it is |
| --- | --- | --- | ---: | ---: | ---: | --- |
| JavaScript library with known vulnerabilities | 10003 | jquery | 2 | 2 | 0 | A page loads jquery 1.12.4, which has published vulnerabilities; the fix loads 3.7.1, the first release no advisory covers. |
| JavaScript library with known vulnerabilities | 10003 | lodash | 2 | 2 | 0 | A page loads lodash 4.17.15, which has published vulnerabilities; the fix loads 4.18.1, the first release no advisory covers. |
| JavaScript library with known vulnerabilities | 10003 | bootstrap | 2 | 2 | 0 | A page loads bootstrap 3.3.6, which has published vulnerabilities; the fix loads 5.3.3, the first release no advisory covers. |
| JavaScript library with known vulnerabilities | 10003 | handlebars | 2 | 2 | 0 | A page loads handlebars 4.0.11, which has published vulnerabilities; the fix loads 4.7.10, the first release no advisory covers. |
| JavaScript library with known vulnerabilities | 10003 | moment | 2 | 2 | 0 | A page loads moment 2.19.3, which has published vulnerabilities; the fix loads 2.31.0, the first release no advisory covers. |
| Script from a compromised CDN domain | 10115 | polyfill-io | 2 | 2 | 0 | A page loads polyfill.io, whose domain was taken over in 2024. |
| Script from a compromised CDN domain | 10115 | bootcdn | 2 | 2 | 0 | A page loads a library from bootcdn.net, part of the same takeover. |
| Third-party resource without integrity | 90003 | cdn-script | 2 | 2 | 0 | A page loads a CDN script without a Subresource Integrity hash. |
| Third-party resource without integrity | 90003 | cdn-stylesheet | 2 | 2 | 0 | A page loads a CDN stylesheet without a Subresource Integrity hash. |

<!-- end of the catalogue -->
