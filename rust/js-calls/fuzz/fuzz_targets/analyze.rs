//! A script, and the summaries an earlier script gave, from a page the crawler does not control:
//! the analysis must end within its limits, without a panic, and give an answer it can write.
//!
//! The input is a script; if its first line is a JSON array, that line is the summaries.

#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use wirezap_js_calls::{Limits, Summary, analyze};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (known, source) = match text.split_once('\n') {
        Some((first, rest)) if first.starts_with('[') => (
            serde_json::from_str::<Vec<Summary>>(first).unwrap_or_default(),
            rest,
        ),
        _ => (Vec::new(), text),
    };
    let limits = Limits {
        max_steps: 200_000,
        ..Limits::default()
    };
    let analysis = analyze(source, &known, &limits);
    let _ = serde_json::to_string(&analysis);
});
