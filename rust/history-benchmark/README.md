# Desktop History benchmark

Run `./gradlew :zap:benchmarkHistory` with Java 17 or 21 and the Rust toolchain
pinned in this workspace. On Windows, use `.\gradlew.bat`. Java CI runs the same
checks on both JVMs. This crate is a test tool and is excluded from distributions.

Rust generates 4,096 synthetic records with shuffled IDs, request text for
`example.invalid` and known note values. It starts the existing History table
test class in a headless JVM. No requests leave the process and no session is read.
The Java bridge holds real History references and their messages in memory. A
test double supplies each initial record in place of the database.

Each trial starts with a fresh table. The workloads append rows using the desktop's
columns, look up present and absent IDs, refresh a row with 32 tags, filter by
note presence, and remove 64 rows near the front, middle or end. Each deletion
batch works backwards through its original range. Java times the operations with
`System.nanoTime`. Setup, transport, validation, disk reads and Swing painting
are outside the interval.

The bridge returns the elapsed time and a length-prefixed byte string. Rust
independently calculates the expected row order, each ID's final index (including
missing IDs), every lookup or filter answer, and the displayed tags. A wrong
length, missing result, mismatch or child process failure fails the run. The
checks cover all 10 warm-ups and 11 measurements. CSV output includes the median
and each individual sample in nanoseconds. Compare fresh JVMs on the same machine. Shared
CI workers enforce correctness and a timeout, with no machine-specific speed cutoff.

The default, `WIREZAP_HISTORY_MODE=isolated`, starts a separate Java process
per workload with normal background compilation. To reproduce all workloads
in one JVM, use `WIREZAP_HISTORY_MODE=shared`. To run them in one JVM with
synchronous compilation (`-Xbatch`), use `WIREZAP_HISTORY_MODE=batch`.
To measure both the first pass and continued use, set `WIREZAP_HISTORY_MODE=sustained`.
This runs six complete passes in the same JVM with normal background compilation.
CSV rows 1–7 after the header are the original shared test, rows 8–14 are the
second pass, and so on. All six passes retain the same warm-ups, measurements
and checks, including the first pass while Java is compiling earlier operations.

## Compare an earlier build

Before recompiling, copy these compiled classes and any nested classes from
`zap/build/classes/java/main` to a separate directory, preserving package paths.

- `org/zaproxy/zap/view/table/DefaultHistoryReferencesTableEntry`
- `org/zaproxy/zap/view/table/DefaultHistoryReferencesTableModel`
- `org/parosproxy/paros/extension/history/HistoryFilter`
- `org/parosproxy/paros/model/HistoryReference`
- `org/parosproxy/paros/model/HttpMessageCachedData`

From the updated checkout, set `WIREZAP_HISTORY_BASELINE` to the absolute path
of that directory and run the Gradle task. Unset it and repeat for the current
build. Only use trusted, binary-compatible classes. Both runs use the same
test bridge, input sequence and independent result checks.

[Measurements and raw timing samples](../../docs/benchmarks/history-2026-12-21.md)
