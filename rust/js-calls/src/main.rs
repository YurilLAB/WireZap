//! `wirezap-js-calls`: the analysis as a program.
//!
//! - `wirezap-js-calls serve` reads one JSON request per line on standard input and writes one
//!   JSON answer per line on standard output, until standard input ends. A request is
//!   `{"id": 1, "source": "...", "known": [summaries]}`; the answer is
//!   `{"id": 1, "analysis": {...}}`, or `{"id": 1, "error": "..."}` for a line it cannot read.
//! - `wirezap-js-calls extract` is the Adaptive Spider's reader of scripts: it reads the JVM's
//!   character tables, then batches of scripts in UTF-16, and answers the endpoints and path
//!   literals of each (see `wirezap_js_calls::extract::serve`).
//! - `wirezap-js-calls analyze [FILE]` analyses one script (standard input without a file) and
//!   prints the analysis as JSON.
//! - `wirezap-js-calls --version` prints the version.

#![forbid(unsafe_code)]

use std::io::{self, BufRead, BufWriter, Read, Write};
use std::process::ExitCode;
use std::thread;

use serde::{Deserialize, Serialize};
use wirezap_js_calls::{Analysis, Limits, Summary, analyze};

/// The longest request line read, in bytes: a script up to the limit, escaped, and its summaries.
const MAX_LINE: usize = 24 * 1024 * 1024;

/// The stack of the thread that parses: deep scripts recurse in the parser.
const STACK: usize = 64 * 1024 * 1024;

#[derive(Deserialize)]
struct Ask {
    id: u64,
    source: String,
    #[serde(default)]
    known: Vec<Summary>,
}

#[derive(Serialize)]
struct Answer<'a> {
    id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    analysis: Option<&'a Analysis>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let run = move || match args.first().map(String::as_str) {
        Some("serve") => serve(),
        Some("extract") => extract(),
        Some("analyze") => one(args.get(1).map(String::as_str)),
        Some("--version") => {
            println!("wirezap-js-calls {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ => Err("usage: wirezap-js-calls serve | extract | analyze [FILE] | --version".to_owned()),
    };
    let outcome = thread::Builder::new()
        .name("analysis".to_owned())
        .stack_size(STACK)
        .spawn(run)
        .map_err(|e| format!("cannot start the analysis thread: {e}"))
        .and_then(|h| {
            h.join()
                .unwrap_or_else(|_| Err("the analysis failed".to_owned()))
        });
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("wirezap-js-calls: {e}");
            ExitCode::FAILURE
        }
    }
}

fn one(file: Option<&str>) -> Result<(), String> {
    let source = match file {
        Some(path) => std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?,
        None => {
            let mut s = String::new();
            io::stdin()
                .read_to_string(&mut s)
                .map_err(|e| format!("standard input: {e}"))?;
            s
        }
    };
    let analysis = analyze(&source, &[], &Limits::default());
    let text = serde_json::to_string_pretty(&analysis).map_err(|e| e.to_string())?;
    println!("{text}");
    Ok(())
}

fn extract() -> Result<(), String> {
    let mut input = io::BufReader::with_capacity(1 << 16, io::stdin().lock());
    let mut output = BufWriter::with_capacity(1 << 16, io::stdout().lock());
    wirezap_js_calls::extract::serve(&mut input, &mut output).map_err(|e| format!("extract: {e}"))
}

fn serve() -> Result<(), String> {
    let limits = Limits::default();
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let mut out = BufWriter::new(io::stdout().lock());
    let mut line = Vec::new();
    loop {
        line.clear();
        let read = (&mut input)
            .take(MAX_LINE as u64 + 1)
            .read_until(b'\n', &mut line)
            .map_err(|e| format!("standard input: {e}"))?;
        if read == 0 {
            return Ok(());
        }
        if line.len() > MAX_LINE && line.last() != Some(&b'\n') {
            // Skip the rest of the line: it is answered as an error, and the next one is read.
            let mut rest = Vec::new();
            input
                .read_until(b'\n', &mut rest)
                .map_err(|e| format!("standard input: {e}"))?;
            write_answer(
                &mut out,
                0,
                None,
                Some("request over the size limit".to_owned()),
            )?;
            continue;
        }
        let answer = match serde_json::from_slice::<Ask>(&line) {
            Ok(ask) => {
                let analysis = analyze(&ask.source, &ask.known, &limits);
                write_answer(&mut out, ask.id, Some(&analysis), None)
            }
            Err(e) => {
                let id = serde_json::from_slice::<serde_json::Value>(&line)
                    .ok()
                    .and_then(|v| v.get("id").and_then(serde_json::Value::as_u64))
                    .unwrap_or(0);
                write_answer(&mut out, id, None, Some(format!("unreadable request: {e}")))
            }
        };
        answer?;
    }
}

fn write_answer(
    out: &mut impl Write,
    id: u64,
    analysis: Option<&Analysis>,
    error: Option<String>,
) -> Result<(), String> {
    let text = serde_json::to_string(&Answer {
        id,
        analysis,
        error,
    })
    .map_err(|e| e.to_string())?;
    writeln!(out, "{text}")
        .and_then(|()| out.flush())
        .map_err(|e| format!("standard output: {e}"))
}
