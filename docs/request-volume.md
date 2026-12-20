# Request volume

An active scan by WireZap sends more requests than one by ZAP 2.17.1, and sends them faster. This page measures
how many more, says where each part comes from, and lists the settings that lower it, so a team can decide whether
the load suits a production site.

- [In short](#in-short)
- [Where the extra requests come from](#where-the-extra-requests-come-from)
- [The rate](#the-rate)
- [Crawling](#crawling)
- [Settings that lower the load](#settings-that-lower-the-load)
- [Scanning a production site](#scanning-a-production-site)
- [What these measurements do not show](#what-these-measurements-do-not-show)

## In short

Every figure comes from the [application benchmark](app-benchmark.md): the same 559 requests put in the Sites tree,
the same scan policy of the scored rules each product has, six threads, the same machine and seed (20261220). The
site counted every request it received after the scan started. The rules counted their own requests, which leave
out the scanner's own checks, such as its requests for random missing pages.

| | ZAP 2.17.1 | WireZap |
|---|---:|---:|
| Requests the site received during the active scan | 132,679 to 132,682 | 214,057 to 214,059 |
| Requests the rules counted | 122,872 to 122,876 | 198,227 to 198,236 |
| ... by the rules both products run | 122,872 to 122,876 | 154,474 to 154,479 |
| ... by the 12 rules only WireZap runs | none | 43,753 to 43,757 |
| Bugs found, of 265 | 163 to 164 | 197 to 198 |
| False positives | 30 | 18 |

WireZap sent 61% more requests and found 34 more bugs. Of the 75,364 extra requests the rules counted, 43,757 (58%)
came from rules ZAP 2.17.1 does not ship and 31,607 (42%) from more injection points in the rules both products
run.

## Where the extra requests come from

### Rules only WireZap runs: 43,757 requests

WireZap bundles rules that ZAP 2.17.1's archive does not ship, among them the beta active scan rules. On this
benchmark 24 of the 34 bugs only WireZap found were found by these rules alone. By requests:

| Rule | Requests |
|---|---:|
| 10095 Backup File Disclosure | 12,900 |
| 90039 NoSQL Injection - MongoDB (Time Based) | 9,250 |
| 40033 NoSQL Injection - MongoDB | 9,063 |
| 40040 CORS Header | 6,086 |
| 43 Source Code Disclosure - File Inclusion | 2,410 |
| 40046 Server Side Request Forgery | 913 |
| 90025 Expression Language Injection | 913 |
| 90028 Insecure HTTP Method | 878 |
| 40038 Bypassing 403 | 876 |
| 42 Source Code Disclosure - SVN | 468 |
| 41, 20012 | none |

A scan policy that turns a rule off removes its requests.

### More injection points in the rules both products run: 31,607 requests

The rules both products run sent 26% more in WireZap. Turning WireZap's additions off one at a time shows how
much each adds. Each setting ran once, and every run found the same 198 bugs with the same 18 false
positives:

| WireZap setting | Requests the rules counted | By the rules both run |
|---|---:|---:|
| Default | 198,236 | 154,479 |
| `wirezap.ascan.paramNames=off` | 184,140 | 142,144 |
| `paramNames` and `wirezap.ascan.cutTails` off | 184,172 | 142,167 |

- **Parameter names: 12,335 requests, 8% of the rules both run.** By default WireZap probes each parameter's name
  and attacks the names the application reads as data
  ([parameter names](browser-evidence-plan.md#owasp-benchmark)). Turning that off changed no finding here. The
  OWASP Benchmark's tests that read a parameter's name are found only with it.
- **One more character for values the application trims: no measurable cost here.** The probe for it sends a
  request only when the answer already shows the value cut short, which no page here does.
- **The rest: 19,295 requests, 16%.** With both additions off, every rule that attacks parameters still sent 15 to
  17% more than in ZAP 2.17.1. Rules that send a fixed number of requests per page, such as Directory Browsing,
  sent the same number.

To see where the 16% comes from, the stored XSS rule's first step (40016) was run alone in each product. It sends
one request per injection point, with a numbered marker as the value, so the site's log shows every point it
attacked. The site recorded every request in full.

| | ZAP 2.17.1 | WireZap default | WireZap, both additions off |
|---|---:|---:|---:|
| Injection points attacked | 619 | 760 | 695 |
| ... query values | 355 | 361 | 361 |
| ... JSON, form and XML bodies | 264 | 272 | 272 |
| ... multipart form fields | none | 62 | 62 |
| ... parameter names | none | 65 | none |
| Requests the rule counted | 720 | 2,558 | 848 |
| Requests the site received in all | 1,362 | 3,202 | 1,492 |

- **Multipart forms: 62 points, 10%.** ZAP 2.17.1 attacked no field of a multipart form. It reads the boundary
  from a lowercased copy of the `Content-Type` header, so it cannot split a body whose boundary has capital
  letters, as browsers' boundaries do (`----WebKitFormBoundary...`). ZAP fixed this upstream (zaproxy commit
  `7038ca7`, January 2026). ZAP 2.17.1 does not have the fix, and WireZap does. WireZap therefore attacks file
  upload and other multipart forms that ZAP 2.17.1 skips.
- **14 points, 2%, on 14 pages where ZAP 2.17.1 left one parameter unattacked.** Its markers ran from 0 to 644,
  yet only 619 reached the site: 26 numbered requests never arrived. WireZap's ran from 0 to 694 and all arrived.
  Since an earlier fix, WireZap runs this rule one message at a time, because the bundled rules share its state
  unsafely between threads
  ([shared state](../zap/src/main/java/org/parosproxy/paros/core/scanner/SharedStateRules.java)); ZAP 2.17.1 runs
  it on every thread at once. Whether that is why ZAP's requests went missing was not checked.

These 12% more points account for most of the 16%. The other rules that attack parameters send several requests
per point, and their extra 3 to 5% was not traced further. WireZap also bundles a newer release of the active
scan rules than ZAP 2.17.1 (ascanrules 85 against 84).

The rule counted 2,558 requests by default because it was the only rule in the scan, so the probes of parameter
names were charged to it: 1,645 requests without a marker that the run with `paramNames` off did not send, 1,229
of them with a parameter renamed. In a full scan each probe's verdict is kept and shared by every rule, and the
rule counted 913. The probes therefore cost about 1,650 requests on this site, whatever the policy.

## The rate

ZAP's active scan waited up to 200 ms for a free thread. WireZap starts the next piece of work as soon as a thread
is free ([details](browser-evidence-plan.md#starting-active-scan-work-without-waiting)), so on a site that answers
at once it sends requests about twice as fast:

| Runs | Threads | Requests the rules counted | Active scan | Requests a second |
|---|---:|---:|---:|---:|
| ZAP 2.17.1, the round's two runs | 6 | 122,872 to 122,876 | 204 to 208 s | 590 to 601 |
| WireZap, the round's two runs | 6 | 198,227 to 198,236 | 152 to 158 s | 1,251 to 1,301 |
| WireZap, later, back to back | 3 | 198,228 | 192.5 s | 1,030 |
| WireZap, later, back to back | 6 | 198,205 | 194.9 s | 1,017 |
| ZAP 2.17.1, later, back to back | 6 | 122,876 | 216.4 s | 568 |

The later runs were slower: the machine had slowed during the day, and WireZap, which keeps its threads busy,
slowed more. With three threads WireZap took as long as with six, because the site and the scanner share four
processors here, so the processors and not the threads set the pace.

On a real site the threads spend most of their time waiting for answers, and the thread count sets the rate:
about the number of threads divided by the time the site takes to answer. On the detection corpus, a site that
took 50 ms to answer got 115 requests a second from WireZap with 6 threads and 288 with 24. A site that answered at
once got a mean of 888 a second with 6 threads and 4,277 in the busiest second, where ZAP's old scheduler sent 260
and 520 ([measured](browser-evidence-plan.md#load-on-the-site-and-sites-that-throttle-the-scan)). Fast sites
therefore see the biggest bursts.

## Crawling

Requests the site received per crawl, and the entries each crawl reached, of 496. Each crawl ran twice and gave the
same reach.

| Crawler | Entries reached | Requests | Time |
|---|---:|---:|---:|
| ZAP 2.17.1 Traditional Spider | 273 | 565 | 2 s |
| ZAP 2.17.1 AJAX Spider | 207 to 208 | 8,187 to 8,245 | 301 s |
| ZAP 2.17.1 Client Spider | 167 | 5,813 to 5,821 | 302 s |
| WireZap Traditional Spider | 273 | 565 | 2 to 3 s |
| WireZap Client Spider | 167 | 7,717 to 7,732 | 302 s |
| WireZap Adaptive Spider | 314 | 758 | 4 s |
| WireZap Adaptive Spider, changes allowed | 463 | 1,129 | 5 to 6 s |
| WireZap Adaptive Spider, changes allowed, with a browser | 463 to 464 | 1,151 to 1,261 | 90 to 93 s |

The Adaptive Spider reaches the most entries for about two and a half requests each. The browser spiders send
more requests for fewer entries. With changes allowed, the Adaptive Spider sends the writes it finds (POST, PUT,
DELETE and the like), so allow them only where writes are acceptable.

## Settings that lower the load

| To | Use | Effect on this benchmark |
|---|---|---|
| Cap the rate | A network rate limit rule ([options](browser-evidence-plan.md#load-on-the-site-and-sites-that-throttle-the-scan)) | Holds every request ZAP sends, spiders included, to the rate set, however many threads |
| Slow down when the site pushes back | `wirezap.ascan.backoff.enabled` (on by default), `.maxSeconds`, `.startRate` | Waits as a 429 or 503 with `Retry-After` asks, and paces the host ([back-off](browser-evidence-plan.md#load-on-the-site-and-sites-that-throttle-the-scan)) |
| Use fewer threads | `scanner.threadPerHost` | The same requests and findings with 3 as with 6. On a site that answers in 50 ms, 6 threads sent 115 requests a second and 24 sent 288 |
| Skip rules | A scan policy without them | The 12 rules ZAP 2.17.1 lacks: 43,757 fewer requests, and the 24 bugs only they found |
| Stop attacking parameter names | `-config wirezap.ascan.paramNames=off` (`probe` is the default, `all` attacks every name) | 7% fewer requests, the same findings here; misses applications that read a name as data |
| Stop the trimmed-value probe | `-config wirezap.ascan.cutTails=off` | No change here; misses reflected XSS in pages that drop the last character |
| Lower attack strength | The policy's strength, per rule or for all | Fewer payloads per point; not measured here |

`scanner.delayInMs` still works but is deprecated upstream in favour of the rate limit rules.

## Scanning a production site

Whether the volume is acceptable depends on the site. What the measurements say:

- **The total grows with what is found to attack.** WireZap's rules sent about 355 requests per message in the
  Sites tree here, against 220 for ZAP 2.17.1's. A site with more parameters, multipart forms or rules turned on
  gets proportionally more.
- **The rate matters more than the total.** Unthrottled, WireZap sent 1,000 to 1,300 requests a second to a site
  on the same machine, and up to 4,277 in one second on the corpus. A real site answers more slowly, which lowers
  the rate, but a fast one still sees bursts. Set a rate limit rule for any site that is not yours to break. It
  holds whatever the scan or the spiders do.
- **The back-off reacts; it does not prevent.** It slows down only after the site answers 429 or 503, so a site
  that falls over before it refuses gets no warning. Use it with a rate limit, not instead of one.
- **More injection points mean more writes.** Multipart forms and parameter names are attacked like any other
  parameter, and attacks on a POST can change data. WireZap scans requests that destroy state after the rest of
  the host ([scanned last](browser-evidence-plan.md#requests-that-destroy-state-scanned-last)). Still, scan
  production only with an account and data you can afford to change, as with ZAP.
- **The additions are separately switchable.** A team that wants ZAP 2.17.1's rules and injection points can
  switch off `paramNames` and the extra rules. It keeps WireZap's other fixes, including the multipart one,
  which now comes from upstream ZAP.

## What these measurements do not show

- One machine, one seed and a site on the same machine that answers in about a millisecond. Real sites are slower
  and their rates lower. The share of extra requests depends on how many parameters, forms and pages a site has.
- Times vary between runs more than request counts do. The runs with `paramNames` off took 185 and 199 seconds,
  longer than the round's default runs, although they sent 7% fewer requests; the machine had slowed by then
  (see [the rate](#the-rate)). Request counts varied by less than 0.02% between runs.
- The extra 3 to 5% from the rules that send several requests per point was not traced to a cause.

The rows are in [the benchmark's second round](benchmarks/appbench-2026-12-20-r2.jsonl) and
[the request volume runs](benchmarks/request-volume-2026-12-20.jsonl).
