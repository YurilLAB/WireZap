//! A build of the program made on another machine answers as this machine's build does. The
//! Windows programs that go in the installers are cross-compiled on Linux; run on Windows, each
//! must give the answers the library gives there.
//!
//! Name the programs to check in `WIREZAP_JS_CALLS_BUILDS`, separated as `PATH` is. Without it the
//! program built with this test is checked.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use wirezap_js_calls::{Analysis, Limits, Summary, analyze};

/// The stack the program gives its analysis, so that this test can read what it can.
const STACK: usize = 64 * 1024 * 1024;

fn programs() -> Vec<PathBuf> {
    match std::env::var_os("WIREZAP_JS_CALLS_BUILDS") {
        Some(list) if !list.is_empty() => std::env::split_paths(&list).collect(),
        _ => vec![PathBuf::from(env!("CARGO_BIN_EXE_wirezap-js-calls"))],
    }
}

/// The fuzz target's seeds: the scripts of a small console, a chunk, clients and handlers.
fn seeds() -> Vec<String> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/corpus/analyze");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&folder)
        .unwrap_or_else(|e| panic!("{}: {e}", folder.display()))
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "js"))
        .collect();
    files.sort();
    assert!(
        files.len() >= 4,
        "the seeds are missing from {}",
        folder.display()
    );
    files
        .iter()
        .map(|p| std::fs::read_to_string(p).unwrap_or_else(|e| panic!("{}: {e}", p.display())))
        .collect()
}

/// Sites, each a list of scripts read in turn with the summaries of the ones before.
fn sites() -> Vec<Vec<String>> {
    let seeds = seeds();
    let nested = |depth: usize| {
        format!(
            "var deep = {}fetch('/deep/{depth}'){};",
            "[".repeat(depth),
            "]".repeat(depth)
        )
    };
    // Every seed many times over, as one bundle of about 2 MB.
    let bundle: String = (0..3000)
        .map(|i| {
            format!(
                "(function () {{\nvar part = {i};\n{}\n}})();\n",
                seeds[i % seeds.len()]
            )
        })
        .collect();
    vec![
        seeds,
        vec![
            "var api = {get: function (u, q) { return fetch('/v1' + u + '?' + new URLSearchParams(q)); }};"
                .to_owned(),
            "api.get('/items', {page: 2}); for (var i = 1; i <= 3; i++) api.get('/chunk/' + i, {});"
                .to_owned(),
            bundle,
        ],
        vec![
            // Text outside ASCII, through the pipes of the machine.
            "fetch('/caf\u{e9}/\u{65e5}\u{672c}?q=' + encodeURIComponent('na\u{ef}ve \u{1f600}'), \
             {method: 'POST', body: JSON.stringify({note: '\u{3b1}\u{3b2}\u{3b3}'})});"
                .to_owned(),
            // Nested brackets: read in full, at the depth where the walk first stops, parsed but
            // cut short, and past the limit where the script is not parsed at all.
            nested(200),
            nested(397),
            nested(398),
            nested(990),
            nested(1200),
            // A script that is not one.
            "function ( {{{ fetch('/broken'".to_owned(),
            String::new(),
        ],
    ]
}

fn expected(source: &str, known: &[Summary]) -> Analysis {
    let (source, known) = (source.to_owned(), known.to_vec());
    std::thread::Builder::new()
        .stack_size(STACK)
        .spawn(move || analyze(&source, &known, &Limits::default()))
        .unwrap_or_else(|e| panic!("cannot start the analysis thread: {e}"))
        .join()
        .unwrap_or_else(|_| panic!("the analysis failed here"))
}

fn check(program: &Path) {
    let shown = program.display();
    assert!(program.is_file(), "{shown} is not a file");

    let version = Command::new(program)
        .arg("--version")
        .output()
        .unwrap_or_else(|e| panic!("cannot start {shown}: {e}"));
    assert!(version.status.success(), "{shown} --version failed");
    assert_eq!(
        String::from_utf8_lossy(&version.stdout),
        format!("wirezap-js-calls {}\n", env!("CARGO_PKG_VERSION")),
        "{shown} --version"
    );

    let mut child = Command::new(program)
        .arg("serve")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot start {shown}: {e}"));
    let mut stdin = child.stdin.take().unwrap_or_else(|| panic!("no stdin"));
    let mut stdout = BufReader::new(child.stdout.take().unwrap_or_else(|| panic!("no stdout")));
    let mut answer = |what: &str| -> serde_json::Value {
        let mut line = String::new();
        let read = stdout
            .read_line(&mut line)
            .unwrap_or_else(|e| panic!("{shown}: unreadable answer to {what}: {e}"));
        assert!(read > 0, "{shown} gave no answer to {what}");
        assert!(
            line.ends_with('\n') && !line.ends_with("\r\n"),
            "{shown}: the answer to {what} does not end with one line feed"
        );
        serde_json::from_str(&line)
            .unwrap_or_else(|e| panic!("{shown}: the answer to {what} is not JSON: {e}"))
    };

    let mut id = 0u64;
    let mut asked = 0usize;
    for (s, site) in sites().iter().enumerate() {
        let mut known: Vec<Summary> = Vec::new();
        for (n, source) in site.iter().enumerate() {
            id += 1;
            let what = format!("script {n} of site {s}");
            let ask = serde_json::json!({"id": id, "source": source, "known": known});
            writeln!(stdin, "{ask}").unwrap_or_else(|e| panic!("{shown}: {what}: {e}"));
            let want = expected(source, &known);
            let got = answer(&what);
            assert_eq!(got["id"], id, "{shown}: {what}");
            let got: Analysis = serde_json::from_value(got["analysis"].clone())
                .unwrap_or_else(|e| panic!("{shown}: {what}: no analysis: {e}"));
            if got != want {
                let text = |a: &Analysis| serde_json::to_string(a).unwrap_or_default();
                let (got, want) = (text(&got), text(&want));
                let at = got
                    .chars()
                    .zip(want.chars())
                    .take_while(|(g, w)| g == w)
                    .count();
                let around = |t: &str| -> String {
                    t.chars().skip(at.saturating_sub(60)).take(200).collect()
                };
                panic!(
                    "{shown}: the answer to {what} differs from this build's at character {at}: \
                     it has {} where this build gives {}",
                    around(&got),
                    around(&want)
                );
            }
            known.extend(want.summaries);
            asked += 1;
        }
    }

    // A line that is no request is answered, and the next one still is.
    writeln!(stdin, "{{not json").unwrap_or_else(|e| panic!("{shown}: {e}"));
    let bad = answer("a line that is no request");
    assert!(
        bad["error"]
            .as_str()
            .unwrap_or("")
            .starts_with("unreadable request"),
        "{shown}: {bad}"
    );
    writeln!(
        stdin,
        "{}",
        serde_json::json!({"id": 9001, "source": "fetch('/after');"})
    )
    .unwrap_or_else(|e| panic!("{shown}: {e}"));
    let after = answer("the request after it");
    assert_eq!(after["id"], 9001, "{shown}");
    assert_eq!(after["analysis"]["requests"][0]["url"], "/after", "{shown}");

    drop(stdin);
    let status = child.wait().unwrap_or_else(|e| panic!("{shown}: {e}"));
    assert!(status.success(), "{shown} ended with {status}");
    println!("checked {shown}: {asked} scripts answered as this build answers them");
}

#[test]
fn a_build_made_elsewhere_answers_as_this_one() {
    let programs = programs();
    assert!(
        !programs.is_empty(),
        "WIREZAP_JS_CALLS_BUILDS names no program"
    );
    for program in &programs {
        check(program);
    }
}
