# Desktop report review on 21 December 2026

This comparison covers the suggestions in **Report > Review and Redact Report**.
It uses a deliberately difficult synthetic corpus. It does not estimate vulnerability
detection rates, compare scanners or measure an end-to-end scan.

## Accuracy

The [Rust benchmark](../../rust/report-benchmark/README.md) ran the original
`ReportSensitiveText` from `f4606a67b` and the updated class against the same
943 distinct combinations of report and redaction history. Java 17 and Java 21
gave the same scores on each run.
[Results by group](report-review-2026-12-21-accuracy.csv)

| Measure | Original | Updated |
|---|---:|---:|
| Reports with every suggestion correct and in order | 615 / 943 | 943 / 943 |
| Complete edited reports matching the expected text | 615 / 943 | 943 / 943 |
| Controls with no suggestions | 364 / 507 | 507 / 507 |
| Correctly labelled spans at the exact offsets | 473 / 660 | 660 / 660 |
| Extra spans | 329 | 0 |
| Missed spans | 187 | 0 |

A partial match counts as one extra span and one miss. No previously correct
report regressed in this corpus. The examples cover bare JSON literals and their
quoted equivalents, escaped quotes, OAuth fields, product versions, compressed
IPv6 addresses, existing secret formats and mixtures of these in multiline reports.
The controls include 213 cases with the expected passages already replaced.
The test applies the suggested ranges using the desktop redaction method and
compares the entire edited text, including every passage meant to stay visible.
Exported documents require separate checks. Read the whole report before sharing it.

## Time spent finding sensitive text

Each cell of elapsed time is in milliseconds for one call on about 256 KiB.
The percentage is the reduction from the original median. Each of the 80 paired
comparisons had a lower median on the updated build. Every call in both builds
had the expected categories, offsets and order.

| Workload | Java 17 original | Updated | Reduction | Java 21 original | Updated | Reduction |
|---|---:|---:|---:|---:|---:|---:|
| Prose | 41.417 | 3.669 | 91.1% | 41.676 | 4.445 | 89.3% |
| Version numbers | 47.398 | 12.796 | 73.0% | 47.622 | 14.233 | 70.1% |
| Addresses and ports | 48.687 | 13.689 | 71.9% | 49.918 | 15.333 | 69.3% |
| JSON fields and email | 38.480 | 14.311 | 62.8% | 39.341 | 15.370 | 60.9% |
| Partially redacted headers | 31.288 | 16.207 | 48.2% | 31.184 | 17.577 | 43.6% |
| Long dotted string | 49.104 | 2.757 | 94.4% | 49.521 | 2.919 | 94.1% |
| Mixed separators | 58.470 | 7.794 | 86.7% | 60.463 | 8.524 | 85.9% |
| Prior email redaction | 52.948 | 17.421 | 67.1% | 53.683 | 17.688 | 67.1% |

The host ran Windows x64 on an AMD Ryzen 5 5600X. The two runtimes were Temurin
17.0.21.1+2 and 21.0.11+10, with a 128 MiB initial and 512 MiB maximum heap.
Each Java version ran five pairs of fresh JVMs, alternating which build ran first.
Each workload had 12 warm-ups followed by 11 measurements. The table shows
the median of the five per-process medians. Timings exclude JVM startup,
transport, decoding, output formatting, editing and rendering. The history
workload passes one earlier redaction to the search. The other workloads pass
none. The dotted string and mixed separators test very long runs of punctuation.
Results depend on the machine, runtime and report contents.

[Raw samples in microseconds](report-review-2026-12-21-timings.csv) ·
[Reproduction instructions](../../rust/report-benchmark/README.md#compare-an-earlier-build) ·
[Labelled examples](../../rust/report-benchmark/src/cases.rs)
