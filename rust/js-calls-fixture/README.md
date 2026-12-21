# Java adapter test fixture

`JsCallsUnitTest` uses this test process to simulate a child that replies, hangs,
exits or produces malformed output. It is never included in a distribution.

Run `cargo test --locked -p wirezap-js-calls-fixture` from `rust/`.
Gradle builds the debug executable for `:zap:test`.

`wirezap-js-calls-fixture MODE TEMPLATE LOG` appends each UTF-8 request line to
LOG and substitutes the numeric request ID for `%ID%` in TEMPLATE. The modes
are `answer`, `once` (exit on the second request), `partial` (half a reply then
exit), `garbage`, `silent`, `exit`, `deaf` (never read) and `flood` (write until
the pipe closes). The test owns the child and its timeout.
