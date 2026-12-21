# wirezap-js-calls

Finds the requests a web page's scripts build, without running them. The Adaptive Spider uses it to reach
addresses a crawler that reads scripts as text cannot see. Before this crate, only a browser could reach them.

| What the script does | What the analysis gives |
|---|---|
| `fetch("/api" + "/users")`, `` fetch(`${API}/items/${id}`) `` with constants | `GET /api/users`, `GET /api/v3/items/42` |
| calls a wrapper: `api.get("/search", {q: "lamp"})` where `api.get` wraps `fetch` | `GET /search?q=lamp`, through the wrapper's summary |
| defines the wrapper in one script and calls it in another (a bundle and its chunks) | the summaries of the first script, given with the second |
| loads chunks in a loop: `for (i = 1; i <= 3; i++) load(i)` with `s.src = "/js/chunk." + i + ".js"` | the three chunk addresses |
| looks a chunk up in a map: `{"12": "a1b2"}[id]` | the address with the value filled in |
| reads the element a handler acts on: `fetch(b.dataset.call, {method: b.dataset.method})` | a template the crawler fills in from each element with those attributes |
| axios (and `axios.create({baseURL})`), jQuery, `XMLHttpRequest`, `sendBeacon`, `EventSource`, `import()`, workers, `location` | the request each sends, with its method, media type and body |

What it cannot evaluate, it leaves out. This covers a value read from input or from an answer, a variable
assigned twice, a loop whose bounds are not numbers, and more than 64 iterations. A write whose body it
cannot build is reported with its body marked unknown, so the crawler lists it and never sends a body made up.

A name the analysis knows as an API (`fetch`, `$`, `jQuery`, `axios`) means that API unless the script
declares the name itself. That covers a function of its own, a variable holding something else (a minified
`let $ = state.get("op")`), and a name taken out of a value by destructuring (`const {op: $} = props`).
A parameter still counts, as in `(function ($) { ... })(jQuery)`. So does a variable that holds the API:
`jQuery.noConflict()`, `window.fetch.bind(window)`, `require("axios")`. An `import()` of a bare specifier
(`import("node:crypto")`, `import("lodash")`) names a package for a bundler or Node, not an address. It is
left out, also when it reaches `import()` through a wrapper's parameter.

## Using it

```
wirezap-js-calls analyze app.js        # one script, its analysis as JSON
wirezap-js-calls serve                 # one JSON request per line on stdin, one answer per line on stdout
wirezap-js-calls extract               # the Adaptive Spider's reader of scripts (binary protocol)
```

A request to `serve` is `{"id": 1, "source": "...", "known": [summaries]}`. The answer is
`{"id": 1, "analysis": {"requests": [...], "datasets": [...], "summaries": [...], "truncated": false, "parseErrors": 0}}`,
or `{"id": 1, "error": "..."}` for a line it cannot read. The program carries no state from one request to
the next. To carry a site's wrappers from its bundle to its chunks, the caller gives back the summaries of
earlier answers.

In WireZap the Java adapter `JsCalls` (in the Adaptive Spider's `crawl` package) starts the program once and
speaks this protocol. The crawl looks for the program at the path in the system property `wirezap.jsCalls`,
then in the installation's `tools` folder. The option `adaptiveSpider.analyseScripts` (default on) turns it
off. After three failures of `serve` in a row, the crawl reads scripts as text only.

## The reader of scripts

`extract` reads scripts as text for the Adaptive Spider ([`src/extract.rs`](src/extract.rs)): the endpoints where a
script uses them (`fetch`, `axios`, jQuery, `XMLHttpRequest.open`, `location`, `window.open`, `href` and
`setAttribute`), its path-like literals and its source map, in one linear pass over UTF-16 code units. It replaced
the Java class `JsExtractor` and gives the same findings in the same order, for the character classes of the JVM
that sends them. The protocol is little-endian and binary:

1. The JVM sends `WZJX`, the version (1), a flag byte, six sets of 8,192 bytes of character classes, the
   supplementary letters and digits as ranges, and the code points whose upper case is made of A to Z alone. The
   program answers `WZJX` and the version.
2. A request is a count of scripts, then each script's length in code units and its chunks of 8,192 units: a byte 0
   and one byte a unit when all fit in Latin-1, or a byte 1 and UTF-16.
3. The answer gives, for each script, the literals too long to read, the number of findings and each one: its kind
   (1 a link, 2 a note), address, method and labels or reason, as a length and UTF-16 units.

Each script is read as it arrives and the answer is written once the whole request is in, so a caller that writes it
all and then reads cannot block. In WireZap `JsExtractor` runs up to 8 copies, sends each page's scripts in one
request and kills a copy that does not answer within 10 seconds plus 1 a MiB. It looks for the program at the path
in the system property `wirezap.jsExtract`, then in the `tools` folder. Without the program, scripts are not read
and each page records why. [The comparison with the Java reader](../../docs/benchmarks/js-reader-2026-12-21.md)

## Limits

Each script is read within these limits. When a limit ends an analysis early, `truncated` is set.

| Limit | Value |
|---|---|
| Script size | 8 MiB |
| Bracket nesting | 1,000 levels (deeper scripts are not parsed) |
| Evaluation steps | 4,000,000 per script; a value costs one more step for each 16 of its weight |
| Loop iterations followed | 64 per loop |
| Weight of one value | 2,048: one per node, and one per 32 bytes of its text (at most 64 KiB) |
| Length of one value's text | 8,192 characters |
| Weight of all the values kept | 1,048,576: variables' values, summaries and requests found |
| Requests or templates reported | 2,000 each |
| Summaries a request may carry | 400 |

The parser runs on a thread with a 64 MiB stack. The adapter gives each script 5 seconds.

A value is built only while it stays within its weight: an object or array that would pass it is
not known, and the rest of it is not read. Past the budget of kept values, a variable is read
again each time it is used instead of kept, and requests and summaries are dropped with
`truncated` set. Large values cost steps by their weight, so the step budget bounds time as well
as work.

These limits were measured on 20 December 2026 with scripts written to defeat them, each about
7.5 MiB, on one Linux machine:

| Script | Before the weight limits | After |
|---|---|---|
| One object of 425,000 fields of 8 KB, read 20,000 times | 5,068 MB, 3.2 s | 119 MB, 0.4 s |
| 215,000 variables of 8 KB, each read | 2,677 MB, 5.1 s | 167 MB, 1.0 s |
| 210,000 arrays of 8 KB values given to a `forEach` wrapper | 1,395 MB, 10.3 s | 214 MB, 1.1 s |
| 241,000 wrappers with 16 KB templates | 518 MB, 0.9 s | 331 MB, 0.8 s |
| 120,000 objects of 56 KB each | not measured | 229 MB, 0.9 s |
| Text joined to 8 MB and more | not measured | 13 MB, 0.1 s |

Parsing alone takes 146 to 307 MB for that much dense code, so no script now costs much more
than its size requires. The crawler sends at most 4M characters. After the largest, the
program, which stays running between scripts, held 48 MB. On the 3,838 files of the npm check
below the requests and templates found did not change. The summaries of 20 highlight.js grammar
functions, which return keyword tables of more than 64 KiB, are no longer given.

## Checked against published code

On 20 December 2026 the release build read every JavaScript file over 1 KiB in 40 npm packages: 3,838 files,
76 million characters. Among them were the swagger-ui, redoc, three.js, Angular, Vue and svelte bundles. Each
package's summaries were carried from file to file. It took 4.8 s in all, with no crash and no error. The
longest file was redoc's 2.5 MB standalone bundle, at 0.16 s. Two files reached a limit.

Libraries rarely call a server of their own, so its answers were few:

- four addresses, each written in the code (three.js examples load physics modules from a CDN);
- four templates.

Before the naming rules above, the same files also gave ten answers that were not addresses. They came from
swagger-ui's Immutable maps named `$`, read as `$.get("responses")`, and from Node's `import("node:crypto")`.

## Build and test

```
cd rust
cargo build --release --locked
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo deny check
```

`cargo test` also reads 20,000 scripts made from a fixed seed out of the pieces the reader of scripts looks for
(calls, quotes, template parts, comments, Java's line terminators, letters outside ASCII, lone surrogates and
literals too long to read). Each reading must keep every address the crawl can hold, be the same twice, and be the
same through the program's protocol, a page of up to six scripts to a request. It runs on every push; the fuzz
targets run each night.

The fuzz targets need a nightly toolchain. `analyze` reads a script, optionally preceded by a line of summaries;
`extract` reads one with the reader of scripts, with invalid UTF-8 turned into lone surrogates:

```
cd rust/js-calls/fuzz
cargo +nightly fuzz run analyze -- -max_total_time=300
cargo +nightly fuzz run extract -- -max_total_time=300
```

On Linux, run `./gradlew :zap:distLinux -PbundleRust=true` from the repository root to build and bundle the program.
The Linux archive then carries it in `tools/`. The Windows installers carry `wirezap-js-calls.exe` the same way,
cross-compiled on Linux for 64-bit and 32-bit Windows: see
[the build steps](../../BUILDING.md#rust-components).

`tests/shipped.rs` checks that a build made on another machine answers as the one on yours. It sends each
program a small console's scripts with their summaries, a 2 MB bundle, text outside ASCII, deeply nested
brackets and a broken script, and compares every answer with the library's. Name the programs in
`WIREZAP_JS_CALLS_BUILDS`, separated as `PATH` is. Without it the test checks the program built with it.

`tests/installed.rs` checks an installed WireZap: that it carries the program, that the program runs, and that
the Adaptive Spider's crawl of a small site requests an address only a script builds, and stops requesting it once
the `tools` folder is renamed. Both runs must finish normally. Name the installation in `WIREZAP_INSTALLED` and run
`cargo test --test installed -- --nocapture` on the machine it was built for; the daemons' logs and the report
`installed.json` go in `WIREZAP_INSTALLED_WORK`. Without `WIREZAP_INSTALLED` the test checks nothing. The Windows
installer workflow runs it on each installation it makes.
