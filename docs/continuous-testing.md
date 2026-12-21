# Fuzzing, mutation and concurrency testing

WireZap's unit tests show that the code does what its authors expected. Five further kinds of
testing look for what they did not expect. They focus on the fork's own code, not the inherited
ZAP codebase:

| Tool | What it checks | When it runs |
| --- | --- | --- |
| [Jazzer](https://github.com/CodeIntelligenceTesting/jazzer) | Coverage-guided fuzzing of the Java code that reads untrusted input | Every push: every saved input is replayed, then each target is fuzzed for 45 seconds. Every night: each target is fuzzed for 10 minutes, starting from the previous night's corpus. |
| [Atheris](https://github.com/google/atheris) | Coverage-guided fuzzing of the Python tools in `tools/wirezap` | Every push: 3,000 inputs for each target. Every night: 10 minutes for each target, with a saved corpus. |
| [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) | Coverage-guided fuzzing of the Rust programs that read untrusted input: `wirezap-js-calls`, which finds the requests scripts build and reads scripts for the Adaptive Spider | Every push: `cargo test` reads 20,000 scripts generated from a fixed seed, with the fuzz target's checks and more. Every night: 10 minutes for each target, starting from the previous night's corpus. |
| [PIT](https://pitest.org) | Mutation testing: whether the tests notice when the code's behaviour changes | Every night, one job for each area of the fork's code. |
| [jcstress](https://github.com/openjdk/jcstress) and stress tests | Concurrency: races, lost updates, deadlocks, and stops and shutdowns that race running work | Every push: the stress tests once and jcstress in `quick` mode. Every night: the stress tests 20 times over and jcstress in `default` mode. |

The push-time checks are in the [Java CI workflow](../.github/workflows/ci.yml). The nightly runs
are in the [Deep testing workflow](../.github/workflows/deep-testing.yml), which can also be run
by hand from the Actions tab to choose the mutation areas, the fuzzing time and the jcstress mode,
or to run only the mutation testing, the fuzzing or the concurrency tests.

## Jazzer fuzz tests

The fuzz tests are in `zap/src/testFuzz`. Each `@FuzzTest` method is one target:

| Target | Code under test | What must hold for every input |
| --- | --- | --- |
| `SpiderInputFuzzTest.scripts` | `JsExtractor` and the reader of scripts it starts (`wirezap-js-calls extract`) | Every reference found is non-blank and no longer than the script. |
| `SpiderInputFuzzTest.pages` | `HtmlPage` | No more forms than `<form` tags; every form's method is GET or POST. |
| `SpiderInputFuzzTest.addresses` | `Canonicalizer` | A canonical address reads back as itself, with the same deduplication key; the scheme is HTTP or HTTPS and the host is never empty. |
| `SpiderInputFuzzTest.json` | `Json` | Any JSON value, written with random escapes and white space by an independent writer, reads back equal; whatever the reader accepts writes back and reads back equal. |
| `SpiderInputFuzzTest.fieldConstraints` | `FormFiller` | A filled value respects the field's `maxlength`. |
| `SpiderInputFuzzTest.classification` | `RiskClassifier` | A link's or form's risk class does not depend on the policy or on what the classifier saw before; a class that is never sent is never allowed; whatever the read-only policy allows, the open policy allows too, and the read-only policy never allows a request that changes data. |
| `RedactorFuzzTest.maskingTwiceChangesNothing` | `Redactor` | Masking an address, a text or a body a second time changes nothing. |
| `RedactorFuzzTest.secretParametersAreMasked` | `Redactor` | A secret under a secret parameter name never survives in an address or a reason. |
| `RedactorFuzzTest.secretFieldsAreMasked` | `Redactor` | A secret never survives in a JSON, form, multipart or XML body. |
| `ThrottleBackOffFuzzTest.waitsFollowTheSite` | `ThrottleBackOff` | Whatever `Retry-After`, `RateLimit` and `Date` headers a site sends, a wait never exceeds five minutes, a numeric `Retry-After` is honoured, the host is stopped at most once, and other routes are held only when the whole site is. |
| `ReportTextFuzzTest.graphemeBoundaries` | Report text redaction | The text's start and end are boundaries, and no boundary splits a surrogate pair. |
| `ReportTextFuzzTest.redaction` | Report redaction | A redaction replaces exactly the selection, on character boundaries; redacting every match leaves none behind. |
| `ReportTextFuzzTest.sensitiveText` | Report sensitive-text search | Findings are sorted, in bounds and separate, and a planted email address is found. |

Each input has a time budget (2 seconds by default; set it with `-Pfuzz.budgetMillis=...`), so
input that makes the code slow fails as surely as input that makes it wrong.

### What Jazzer found

The first runs found seven bugs in the Adaptive Spider. Each input that found one is kept under
`zap/src/test/resources/.../*FuzzTestInputs/` and is replayed by every build, and each bug also
has a readable unit test in `AdaptiveSpiderFuzzFindingsUnitTest`:

- **A stray `%` was decoded twice.** `%%37` became `%7` and then `w`, so the address asked for
  was not the one the page named, and it changed each time it was read. A `%` that does not start
  an escape is now written as `%25`.
- **A malformed IPv6 host was accepted.** `http://[s/x` produced the host `[s`. A bracketed host
  must now be a whole IPv6 address.
- **A canonical address was not always canonical.** A path, query or route with a raw space or
  other character a browser escapes changed when canonicalized again, so the same page could be
  queued twice. Every part is now escaped as a browser escapes it.
- **Long JSON integers lost precision.** Any integer of 19 digits or more became a `double`, so
  `12345678901234567890` was read as `12345678901234567000`. Integers are now `Long` or
  `BigInteger`.
- **A JSON number too large for a `double` broke the writer.** `7e4444` became `Infinity`, which
  is not JSON. It is now kept as a `BigDecimal`.
- **A form body that started with `<` was not masked.** The redactor took it for XML and left
  `privateKey=...` unmasked. A body sent as a form is now always masked as a form.
- **Masking once was not always enough.** Found on CI on the day the fuzzing went in: a name that
  only reads as a secret's once its percent escapes are undone could keep its value in the record
  until the text was masked a second time. The redactor now masks until a pass changes nothing.

### Run them locally

```sh
# Replay every saved input (this is part of ./gradlew check).
./gradlew :zap:testFuzz

# Fuzz one target for two minutes. New inputs go to zap/.cifuzz-corpus (ignored by git); an
# input that fails is written to zap/src/test/resources/<package>/<Class>Inputs/<method>/.
JAZZER_FUZZ=1 ./gradlew :zap:testFuzz \
  --tests org.zaproxy.zap.extension.adaptivespider.crawl.SpiderInputFuzzTest.addresses \
  -Pjazzer.maxDuration=2m

# List the targets.
python3 .github/scripts/fuzz-targets.py zap/src/testFuzz/java
```

When the fuzzer finds a failing input, fix the code, keep the `crash-*` file it wrote so every
build replays it, and add a unit test that shows the bug in readable form.

## Atheris fuzz targets

The Python fuzz targets are the `tests/fuzz_wirezap_*.py` files. The nightly workflow finds them
by name, so a new target is fuzzed without changing the workflow; add it to the loop in the
`fuzz` job of the Java CI workflow to fuzz it on every push as well.

`fuzz_wirezap_coverage.py` checks the assessment coverage record of
[`tools/wirezap/coverage.py`](../tools/wirezap/coverage.py) against an independent reading of the
rules in [the assessment evidence guide](assessment-evidence.md). It also checks that the result
does not depend on the order of the observations, on unrelated observations or on repeated
routes. Most generated records are complete or nearly complete, so the rules that decide between
"complete" and "partial" are tested often. A changed rule (for example, counting a `206` response
as reached) is found within seconds.

```sh
python3 -m pip install --require-hashes --no-deps -r tests/fuzz-requirements.txt
PYTHONPATH=. python3 tests/fuzz_wirezap_coverage.py -max_total_time=60 -max_len=1024
```

## Mutation testing with PIT

PIT changes the compiled code one small step at a time. It reverses a condition, moves a
boundary, removes a call or returns a different value, then runs the tests against each change
(a *mutant*). A mutant the tests notice is *killed*. A mutant that *survives* is a change in
behaviour that no test would notice, such as a removed permission check or validation that was
switched off.

Only the fork's own code is mutated, one area at a time:

| Area | Classes | Tests |
| --- | --- | --- |
| `spider-policy` | `RiskClassifier`, `RiskClass`, `ActionPolicy`, `Redactor` | Adaptive Spider tests |
| `spider-parsers` | `Canonicalizer`, `HtmlPage`, `DeepPages`, `JsExtractor`, `FormFiller`, `FormModel`, `PatternGenerator`, `Json`, `ValueClass` | Adaptive Spider tests |
| `spider-sources` | `HttpSources`, `OpenApiSample`, `ShapeFingerprinter`, `TemplateLearner`, `Evidence` | Adaptive Spider tests |
| `spider-crawler-a-m`, `spider-crawler-n-z` | `Crawler`, in two halves by the first letter of the method's name | Adaptive Spider tests |
| `scanner` | `ThrottleBackOff`, `VariantParameterNames`, `ParameterNameProbes`, `StateDestroyingRequests`, `VariantCutTails`, `CutTailProbes`, `FileExistenceScanRule` | Their unit tests |
| `network` | `CrawlResponseReuse`, `SpiderSignInWatch`, `BrowserRequestGuard`, `SessionHttpState` | Their unit tests |
| `reports` | `Report*`, `FindingsReport`, `AlertPrecision`, `RedactedAlertSummary` | Their unit tests |

PIT's default mutators make exactly the changes a weak test misses: a negated or removed
condition (a permission check reversed or skipped), a moved boundary (`<` for `<=`), a removed
call (validation that no longer runs) and a different return value (`true` for `false`, an
empty result, `null`).

The scores measured on 19 December 2026, with four threads on four cores. The first three rows were
measured locally, and the hosted runner's nightly job gave the same scores; the spider rows come
from the hosted runner. The `scanner` row was measured again locally after `VariantCutTails`,
`CutTailProbes` and `FileExistenceScanRule` joined the area (332 mutants and 81.6% before them):

| Area | Mutants | Killed | Score | Floor | Time |
| --- | ---: | ---: | ---: | ---: | ---: |
| `network` | 624 | 542 | 86.9% | 84% | 2 min |
| `scanner` | 475 | 385 | 81.1% | 79% | 2 min |
| `reports` | 2,567 | 1,905 | 74.2% | 71% | 21 min |
| `spider-policy` | 773 | 664 | 85.9% | 83% | 34 min |
| `spider-sources` | 844 | 537 | 63.6% | 61% | 53 min |
| `spider-parsers` | 1,440 | 1,071 | 74.4% | 71% | 91 min |
| `spider-crawler-a-m` | 1,072 | 625 | 58.3% | 55% | 2 h 45 min |
| `spider-crawler-n-z` | 1,061 | 671 | 63.2% | 60% | 2 h 25 min |

The spider areas run the whole Adaptive Spider suite, crawls included, against each mutant, so they
are the slowest. The crawler alone took more than three and a half hours in one job, so it is
mutated in two halves of about the same size, each in its own job, well inside the 330 minutes a
job may take.

The first run of `spider-policy` left 82 mutants alive, most of them boundaries in the redactor's
parsing helpers. Some were changes that would have left a secret unmasked unnoticed, such as
reading a JSON name whose last character is written as an escape (`"passwor\u0064"`) without
undoing the escape. `AdaptiveSpiderRedactorEdgesUnitTest` now covers those edges.

Each night's job writes the score, a table for each class and the surviving mutants to its run
summary, and uploads the full HTML report. A mutant whose test process
died is not counted as killed, although PIT counts it: when a process dies for a reason that has
nothing to do with the mutant, the score would otherwise rise instead of fall. [`mutation-baseline.json`](../.github/mutation-baseline.json)
holds a floor for each area. A night whose score falls below its area's floor fails, so a change
that weakens an area's tests is seen the day after it lands. Raise a floor when the tests improve.

```sh
./gradlew :zap:pitest -Ppit.area=network -Ppit.threads=4
# Report: zap/build/reports/pitest/network/index.html
python3 .github/scripts/summarize-pitest.py zap/build/reports/pitest/network/mutations.xml network \
  --baseline .github/mutation-baseline.json

# Narrow an area while looking into a survivor; -Ppit.verbose=true shows the test processes' output.
./gradlew :zap:pitest -Ppit.area=spider-policy \
  -Ppit.classes=org.zaproxy.zap.extension.adaptivespider.crawl.Redactor \
  -Ppit.tests=org.zaproxy.zap.extension.adaptivespider.crawl.CrawlPartsUnitTest
```

## Concurrency testing

WireZap changed how scans are scheduled, paced, paused and stopped. Two kinds of tests check
that these changes are safe when threads race.

### jcstress

The [jcstress](https://github.com/openjdk/jcstress) tests in `zap/src/jcstress` run two or more
actions at the same time millions of times and record every outcome. An outcome marked forbidden
fails the run.

| Test | Race | Forbidden outcome |
| --- | --- | --- |
| `SessionHttpStateStress.NeverMissing` | A response stores the session cookie while another request is prepared | The request goes without the cookie |
| `SessionHttpStateStress.NewerValueKept` | Two responses update the same cookie | The older value comes back |
| `SessionHttpStateStress.DeletionOnlyIfUnchanged` | A cookie is deleted while a newer value arrives | The newer value is deleted, or the deletion is lost |
| `SessionHttpStateStress.PlainStateLosesTheCookie` | The first test on a plain `HttpState` | None. This control should report the lost cookie as *interesting*, which shows the harness can see the race. |
| `CrawlResponseReuseStress.UnsafeRequestWhileInFlight` | A POST to the same host while a page is being fetched | The page from before the POST is kept for reuse |
| `CrawlResponseReuseStress.ClearedWhileInFlight` | The session is cleared while a page is being fetched | A page of the old session is kept |
| `CrawlResponseReuseStress.OtherHostChanged` | A POST to another host while a page is being fetched | The page is lost (a control that reuse still works) |
| `ThrottleBackOffStress.TurnsAreUnique` | Two threads take a turn at the site's pace | Two requests in one turn, or a turn skipped |
| `ThrottleBackOffStress.ThreeRoutesMakeTheSiteLimit` | Three routes are throttled at once | The site-wide limit is missed or taken twice |
| `ThrottleBackOffStress.TheHostStopsOnce` | Two threads find the site's wait too long | A request is sent early, or the scan is told to stop the host twice or never |

### Stress tests

The stress tests in `zap/src/testStress` drive the real classes from many threads, repeat each
case many times and, after every test, fail on any deadlock (found with `ThreadMXBean`), any
uncaught exception and any thread left behind. A test that hangs prints every thread's stack.

| Concern | Test |
| --- | --- |
| A stop and the end of the crawl at the same moment | `AdaptiveSpiderLifecycleStressTest.aStopThatRacesTheEndOfTheCrawlEndsTheScanOnce` |
| Pause, resume and stop from many threads at once | `AdaptiveSpiderLifecycleStressTest.pauseResumeAndStopFromManyThreadsNeverHang` |
| Every worker thread stuck in a request (an exhausted pool) | `AdaptiveSpiderLifecycleStressTest.aStopEndsACrawlWhoseEveryThreadIsStuckInARequest` |
| Clean-up after requests that throw | `AdaptiveSpiderLifecycleStressTest.failingRequestsAreCleanedUp` |
| A session closed and a new one opened while scans start and run | `AdaptiveSpiderLifecycleStressTest.aSessionChangeWhileScansStartAndRunEndsThemAllAndTheNextSessionScans` |
| Application shutdown while scans run | `AdaptiveSpiderLifecycleStressTest.shuttingDownWhileScansRunEndsEveryScanAndThread` |
| Many scan threads sharing one site's pace | `ThrottleBackOffStressTest.sixteenThreadsShareOnePaceWithoutSharingATurn` |
| A stop that releases every waiting thread | `ThrottleBackOffStressTest.stoppingTheScanReleasesEveryWaitingThreadAtOnce` |
| An interrupted wait | `ThrottleBackOffStressTest.anInterruptedWaitEndsAndKeepsTheInterrupt` |
| Many threads deciding to stop one host | `ThrottleBackOffStressTest.manyThreadsFindingTheWaitTooLongStopTheHostOnce` |
| Reports made while alerts arrive | `FindingsReportStressTest.reportsMadeWhileAlertsArriveNeverFail` |

```sh
./gradlew :zap:testStress                       # once, as on every push
./gradlew :zap:testStress -Pstress.rounds=20    # twenty times the rounds, as every night
./gradlew :zap:jcstress -Pjcstress.mode=quick   # sanity, quick, default or tough
./gradlew :zap:jcstress -Pjcstress.tests=SessionHttpState   # only the tests whose name matches
# Report: zap/build/reports/jcstress/index.html
```
