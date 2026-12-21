# Checking the reader of scripts against the Java one

This test-only program checks `wirezap-js-calls extract`, the Adaptive Spider's reader of
scripts, against `JsExtractor`, the Java reader it replaced. It reads no user data, sends no
network requests and ships in no distribution.

## Run

From the repository root, with Java 17 or newer and the pinned Rust toolchain:

```sh
./gradlew :zap:testClasses :zap:writeTestRuntimeClasspath
cd rust
cargo build --locked
cargo run --locked --quiet -p wirezap-js-extract-check -- --cases 20000
```

On Windows use `./gradlew.bat`. The program uses `JAVA_HOME` when set, otherwise `java` and
`javac` on the path. Java CI runs it on Java 17 and 21 with `--chart` and keeps each chart as
an artifact, `js-reader-chart-java17` and `js-reader-chart-java21`.

| Option | What it does |
|---|---|
| `--cases N` | Generated pages to compare (default 20,000). |
| `--seed S` | The generator's seed (default 1). |
| `--corpus DIR` | Also compares every `.js`, `.mjs` and `.cjs` file under the folder; repeatable. |
| `--timings` | Then times both readers on the corpus, or on 8 generated scripts of 1 MiB without one. |
| `--chart FILE` | Times them as `--timings` does and draws the timings in `FILE`, an SVG chart in the style of the documentation's charts. |
| `--program PATH` | The reader to run. The default is `rust/target/release` with `--timings` when built, else `rust/target/debug`. |
| `--baseline DIR` | Compiled classes of the Java reader, instead of compiling it from git. |

## What it compares

The Java reader comes from commit `8569948`, the last that had it: the program reads its
source with `git show` and compiles it with `javac --release 17`. In a shallow clone, fetch
that commit first. Two JVMs run the bridge, a `main` in the test class `CrawlPartsUnitTest`:
one with the Java reader first on the class path, and one with the current `JsExtractor` and
the program. Each reading reports every call made to the crawl's sink, in order: links with
their source, text and labels, notes with their method, source and reason, and any gap. It
also reports the long literals counted, the nanoseconds the reading took and the bytes the
thread allocated. Any difference in the calls or the count fails the run and prints the first
five pages that differ.

Each generated page holds up to six scripts and is also read by the Rust reader in one
request, as the crawl reads a page, which must give the same as reading the scripts one by
one. [The generator's ingredients and results](../../docs/benchmarks/js-reader-2026-12-21.md)

The timings give each reader's first pass in a fresh JVM, its best warm pass, what the JVM
allocated per pass, the median time for a small page of 40 handlers and 2 scripts, and the
peak memory of the reader's process (from `/proc` on Linux and `Get-Process` on Windows).
