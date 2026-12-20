WireZap compared with ZAP 2.17.1
================================

On 20 December 2026 WireZap and the official ZAP 2.17.1 release scanned the same three targets with the same
settings, on the same machine, in two rounds. This page gives the method, every result, what the differences
come from and what the comparison does not show. The [README](../README.md#wirezap-compared-with-zap) has the
charts.

## Table of contents

- [What was compared](#what-was-compared)
- [Results](#results)
- [What the differences come from](#what-the-differences-come-from)
- [What this comparison does not show](#what-this-comparison-does-not-show)
- [Repeat it](#repeat-it)

## What was compared

| | ZAP 2.17.1 | WireZap |
| --- | --- | --- |
| Package | The official Linux archive, checked against the SHA-256 ZAP publishes for it (`422ef542…`) | The Linux package built from `cc64afa` |
| Add-ons | Those the archive ships | Those WireZap pins ([bundle manifest](../zap/src/main/main-add-ons.yml)) |
| Java | OpenJDK 21, each launcher's default heap (both take a quarter of the machine's memory) | The same |
| Machine | One Linux container, 4 processors, 15 GiB of memory | The same |

Each product scanned each target twice. The product that went first alternated between rounds, and nothing else
ran on the machine during the scans.

- **[OWASP Benchmark](https://owasp.org/www-project-benchmark/) 1.2**, an answer key neither project wrote: the
  command injection, SQL injection, cross-site scripting and path traversal sections, 777 vulnerable and 701 safe
  test cases. Each section was scanned in a fresh Benchmark container with no network but ZAP's, `/etc/passwd`
  read-only, seeded with each test's own inputs, with only that section's rules at medium strength and threshold
  and 4 threads. Stock ZAP has no rule 300001, WireZap's own path traversal rule, so its path traversal scans ran
  rule 6 alone. [Harness](../tests/benchmark_wirezap_owasp_benchmark.py)
- **The seeded detection corpus**, WireZap's own test site: its server edition, 161 seeded issues and their
  decoys, scanned with the same plan by both (the same spider, the same list of active rules, the same report),
  on a loopback-only network. A rule a product does not have is reported by its plan as unrecognised and does
  not run. [Harness](../tests/benchmark_wirezap_detection_corpus.py)
- **[DVWA](https://github.com/digininja/DVWA)**, an application neither project wrote: a fresh container for every
  scan, the Traditional Spider for up to 3 minutes signed in as admin, then the default scan policy as admin with
  4 threads and a 15-minute cap, grading 7 vulnerable modules. [Harness](../tests/benchmark_wirezap_dvwa_detection.py)

While each scan ran, a sampler read the ZAP process's peak resident memory (`VmHWM`) and its CPU time from
`/proc` four times a second; both cover the whole run, from ZAP's start to its stop.

## Results

Where the two rounds differed, a cell gives both ends.

| Measure | ZAP 2.17.1 | WireZap |
| --- | ---: | ---: |
| OWASP Benchmark score, mean of four sections (higher is better) | 0.646 | 0.873 |
| Benchmark vulnerable cases found, of 777 | 547 to 548 | 711 |
| Benchmark safe cases reported, of 701 | 2 to 3 | 1 to 3 |
| Corpus issues found, of 161 | 145 | 156 |
| Corpus false positives | 28 | 4 |
| DVWA modules found, of 7 | 6 to 7 | 7 |
| DVWA requests answered with the sign-in page | 44 to 355 | 0 |
| Benchmark scan time, four sections, seconds | 285 to 287 | 182 to 185 |
| Benchmark CPU time, four scans, seconds | 465 to 468 | 419 to 423 |
| Benchmark peak memory of the largest scan, MiB | 1,238 | 1,228 |
| Benchmark requests, four sections | 185,220 to 185,222 | 202,329 to 202,363 |
| Corpus scan time, seconds | 104 to 105 | 69 to 70 |
| Corpus CPU time, seconds | 59 to 66 | 72 to 76 |
| Corpus peak memory, MiB | 1,334 to 1,737 | 1,243 to 1,503 |
| Corpus requests | 23,775 to 24,283 | 38,330 to 38,468 |
| DVWA scan time, seconds | 445 to 451 | 519 to 521 |
| DVWA CPU time, seconds | 89 to 100 | 96 to 101 |
| DVWA peak memory, MiB | 1,240 to 1,307 | 1,166 to 1,190 |
| DVWA requests | 8,732 to 8,766 | 13,333 to 13,345 |
| Scans that completed | 12 of 12 | 12 of 12 |

### OWASP Benchmark by section

| Benchmark section | Cases (vulnerable, safe) | ZAP 2.17.1: found, false positives | WireZap: found, false positives | ZAP 2.17.1 score | WireZap score |
| --- | --- | --- | --- | ---: | ---: |
| Command injection | 126, 125 | 100, 0 | 118, 0 | 0.794 | 0.936 |
| SQL injection | 272, 232 | 239 to 240, 2 to 3 | 272, 1 to 3 | 0.870 | 0.991 |
| Cross-site scripting | 246, 209 | 186, 0 | 246, 0 | 0.756 | 1.000 |
| Path traversal | 133, 135 | 22, 0 | 75, 0 | 0.165 | 0.564 |

The safe SQL injection cases reported were `00938`, `02450` and `02739` (stock, round 1, and WireZap, round 1), `00838` and `01818` (stock, round 2) and `01818` (WireZap, round 2). Both rounds of WireZap passed the CI gate against the [recorded baseline](../tests/fixtures/owasp-benchmark-baseline.json), whose known false positives include all of these.

### Seeded corpus

| Corpus category | Seeded | ZAP 2.17.1: found, false positives | WireZap: found, false positives | ZAP 2.17.1 precision, recall | WireZap precision, recall |
| --- | ---: | --- | --- | --- | --- |
| Active | 71 | 60, 6 | 67, 0 | 0.909, 0.845 | 1.000, 0.944 |
| Passive | 90 | 85, 22 | 89, 4 | 0.794, 0.944 | 0.957, 0.989 |

### DVWA

| | ZAP 2.17.1, round 1 | ZAP 2.17.1, round 2 | WireZap, round 1 | WireZap, round 2 |
| --- | ---: | ---: | ---: | ---: |
| Modules found, of 7 | 6 (brute force missed) | 7 | 7 | 7 |
| Alerts | 557 | 569 | 838 | 838 |
| Requests to DVWA in the scan | 8,766 | 8,732 | 13,345 | 13,333 |
| Seconds, crawl and scan | 445 | 451 | 519 | 521 |
| Scan requests answered with the sign-in page | 355 (354 from the SQL injection rule) | 44 (the path traversal rule) | 0 | 0 |
| Peak memory, MiB | 1,307 | 1,240 | 1,190 | 1,166 |
| CPU seconds | 89 | 100 | 96 | 101 |

A request DVWA answers with its sign-in page went without a live session, so the rule that sent it judged a signed-out page. In stock's first round that was 354 of the SQL injection rule's requests, and the rule missed the brute-force form; the same happened in one of five stock runs on 11 December ([stock ZAP and WireZap on DVWA](browser-evidence-plan.md#stock-zap-and-wirezap-on-dvwa)). Stock 2.17.1 still has the cookie race WireZap fixed: a request that copies the user's cookies while another answer is being written back goes without the session cookie ([details](browser-evidence-plan.md#requests-sent-without-the-session-cookie)). WireZap's extra alerts and requests come mostly from the beta active and passive rules it bundles.

## What the differences come from

**More of the Benchmark's vulnerable cases.** Each of these was measured on its own when it was added (see
[OWASP Benchmark](browser-evidence-plan.md#owasp-benchmark) and
[values with a dropped last character and files that only exist](browser-evidence-plan.md#values-with-a-dropped-last-character-and-files-that-only-exist)):

- WireZap attacks a parameter's name when a probe shows the application reads names as data, and percent-encodes
  a cookie attack that a cookie cannot carry: the cases that read `getParameterNames()` or a cookie. That is the
  18 more command injection cases, the 32 or 33 more SQL injection cases, 32 of the 60 more cross-site scripting
  cases and 2 of the 53 more path traversal cases.
- It adds one character to an attack on a value whose last character the application drops: the other 28 cross-site
  scripting cases.
- Its rule 300001 reports a page that only says whether a file exists: the other 51 path traversal cases.

**The Benchmark's false positives.** Both products report a few of the same safe SQL injection cases (`00938`,
`02450`, `02739`, `01818` and `00838` here): the SQL injection rule's boolean check, which both use, sees the
table change under it as other tests write to it. WireZap checks each boolean alert again and drops it when the
original request, sent again, gets the same kind of page; that removes most of them, not all, and which ones a
round reports varies.

**More of the corpus, with fewer false positives.** WireZap ships the beta active and passive rules, which stock's
archive does not (the backup file, CORS, Permissions-Policy and site isolation rules among them), and gives the
rules that scan a whole host the scan's first node, so they ask for `/.git/config` rather than for a file in the
last directory found. It also drops an alert where it is raised when its own response shows the reported
condition does not hold ([alerts their own response disproves](browser-evidence-plan.md#alerts-their-own-response-disproves)):
that is most of the difference in false positives.

**Faster, while sending more requests.** ZAP's active scan looked for a free thread every 200 ms; WireZap starts
the next request as soon as a thread is free ([starting active scan work without waiting](browser-evidence-plan.md#starting-active-scan-work-without-waiting)).
On a site that answers quickly the threads were idle most of the time, so WireZap's scans finished sooner while
sending more requests: on the Benchmark, its parameter-name probes, the extra character and rule 300001; on the
corpus, the rules stock does not ship.

**CPU time and memory.** WireZap used less CPU time on the Benchmark, almost all of the difference in the SQL
injection section, whose scan also took it about half as long; why stock used more there was not profiled. It used
more on the corpus, where it sent 60% more requests. Peak memory was much the same for both: it is set by how far
the JVM lets the heap grow before it collects, and it varied as much between two rounds of one product as between
the products.

## What this comparison does not show

- **One machine, two rounds.** Times vary from run to run; the tables give both rounds.
- **Each product as it ships.** Part of WireZap's lead on the corpus and in DVWA's alerts comes from add-ons
  it bundles and stock's archive does not; stock ships the AJAX Spider and DOM XSS add-ons, which WireZap leaves
  out. The Benchmark scans ran the same rules in both, except rule 300001.
- **Seeded with each test's inputs.** The Benchmark scans were not crawled, so they score higher than ZAP's
  published daily scan, which crawls; the earlier [crawled rounds](browser-evidence-plan.md#owasp-benchmark) show
  the same order between the two.
- **The corpus is WireZap's own.** It was built while WireZap was developed, so it can only show what was seeded;
  the Benchmark and DVWA are not.
- **No browser-driven scanning.** The scans used the Traditional Spider and the active scan; the browser edition of
  the corpus and the client spiders are compared in the [corpus comparison](browser-evidence-plan.md#stock-zap-and-wirezap-on-the-corpus).

## Repeat it

The rows of every scan are in [zap-comparison-2026-12-20.jsonl](benchmarks/zap-comparison-2026-12-20.jsonl) and
the summary the charts are drawn from in [zap-comparison-2026-12-20-summary.json](benchmarks/zap-comparison-2026-12-20-summary.json).
To scan again, run each harness with each installation as the links above describe, add `product` (`stock` or
`wirezap`) and `round` to each row, and add one `resources` row per scan with its peak memory and CPU time.
`summarize` refuses, and writes nothing, when the rows do not make one complete comparison: a scan measured twice,
a round missing for either product, benchmarks run a different number of rounds, a scan without its resources
row (or resources without their scan), rows of one part scored against different answer keys, or a scan that did
not complete. A scan that did not complete may be kept with an `excluded` reason; it then counts as a scan that
did not complete and its round must be run again. Then:

```sh
python3 tests/benchmark_wirezap_zap_comparison.py summarize rows.jsonl summary.json
python3 tests/benchmark_wirezap_zap_comparison.py tables summary.json
python3 tests/benchmark_wirezap_zap_comparison.py charts summary.json docs/images/comparison
```
