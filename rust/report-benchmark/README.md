# Desktop report review benchmark

This test-only program checks the suggestions made by **Find Sensitive Text** in the
desktop report reviewer. It generates synthetic reports locally. It reads no user
reports, sends no network requests and ships in no distribution. Its scores describe
text redaction only. They say nothing about the detection rate of a vulnerability scanner.

## Run

From the repository root, with Java 17 or 21 and the pinned Rust toolchain available, run

```sh
./gradlew :zap:testClasses
cd rust
cargo run --locked --quiet -p wirezap-report-benchmark -- --timings
```

On Windows use `./gradlew.bat`. Omit `--timings` for just the accuracy check.
The program uses `JAVA_HOME` when set, otherwise `java` on the path. Java CI runs
both checks on each supported Java version.

## What counts

Each example in [cases.rs](src/cases.rs) marks the expected text and its category.
Rust calculates the start and exclusive end in UTF-16 units, including characters
outside the basic multilingual plane. The benchmark calls the desktop's search
method. The history examples supply one previously redacted passage and check its
other spellings in the report.

- Each expected span must match its category and both offsets exactly, in reading order.
  A truncated or overlong highlight counts as both an extra span and a missed span.
  A duplicate counts as an extra. A change in order also fails the run.
- Clean controls expect no suggestions. They include public fields, version strings,
  loopback addresses, JSON literals and reports with the expected passages replaced
  by `[REDACTED]`. Masked reports are generated from the labels independently of
  the reviewer's output.
- Each accuracy example applies the returned ranges through `ReportTextRedaction.redact`.
  The entire result must equal the expected edit, including all untouched text.
  On a clean control the input must survive unchanged.
- Mixed reports put the same value in a public and a private field. Other examples
  pair quoted values with bare literals and real addresses with similar version numbers.
  The suite deliberately concentrates on boundary cases. Its frequencies are not
  an estimate of how often these inputs occur in practice.

The optional timing pass repeats each labelled line to just under or at 256 KiB.
It checks **every** offset and category on all 12 warm-ups and 11 measured calls per
workload. The Java timer covers only `ReportSensitiveText.find`, excluding JVM startup,
input decoding, output formatting and transport. The output gives microseconds per
call and the median. CI checks correctness and completion within three minutes.
Wall-clock changes on shared runners need a separate controlled comparison.

## Compare an earlier build

Save the old `org/zaproxy/zap/extension/alert/ReportSensitiveText*.class` files from
`zap/build/classes/java/main`, preserving the package directories, before recompiling.
Use a trusted build with a compatible method signature. Set `WIREZAP_REPORT_BASELINE`
to the saved class root for the old run, then unset it for the new run. This loads
the same current test bridge and the same labelled cases for both runs.

An accuracy mismatch prints diagnostics with categories and offsets, finishes the
requested timings and exits nonzero. A missing class, broken protocol or incorrect
timed result also fails. Compare timings only when both runs completed every workload.
Alternate the order over several fresh JVMs on the same machine.

To reproduce the [December comparison](../../docs/benchmarks/report-review-2026-12-21.md)
from a checkout that includes the original commit, compile the current test classes
first. From the repository root in a POSIX shell, build the old class in isolation
with a JDK, keeping the working tree intact.

```sh
base=$(mktemp -d)
git show f4606a67b:zap/src/main/java/org/zaproxy/zap/extension/alert/ReportSensitiveText.java > "$base/ReportSensitiveText.java"
javac --release 17 -encoding UTF-8 -cp zap/build/classes/java/main -d "$base" "$base/ReportSensitiveText.java"
cd rust
WIREZAP_REPORT_BASELINE="$base" cargo run --locked --quiet -p wirezap-report-benchmark -- --timings
cargo run --locked --quiet -p wirezap-report-benchmark -- --timings
```

The first run should report 328 differing cases and exit with status 1.
The second should exit with status 0.

## Test bridge

Rust starts `ReportSensitiveTextUnitTest.main` with the Gradle test and main classes
and main resources. A request has three UTF-8 fields, each prefixed by a big-endian
signed 32-bit byte length (at most 2 MiB). They contain the report, a previous
selection (empty for none), and the expected edited text. A length of `-1` in
the first field ends the session. In the last field it skips the edit for timing.

The bridge returns one line per report, starting with elapsed search time in
nanoseconds. For accuracy cases the next field tells whether the edited text
matched. The remaining fields are space-separated `KIND:start:end` entries.
No report text is returned.

[Measured results and raw samples](../../docs/benchmarks/report-review-2026-12-21.md)
