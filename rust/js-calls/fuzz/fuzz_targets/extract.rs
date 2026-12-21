//! A script from a page the crawler does not control, read by the Adaptive Spider's reader of
//! scripts: the reading must end without a panic, and every address it gives must be one the
//! crawl can hold. Invalid UTF-8 becomes lone surrogates, which a Java string can hold too.

#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
use wirezap_js_calls::extract::{Finding, JavaChars, MAX_LITERAL, extract};

fuzz_target!(|data: &[u8]| {
    static CHARS: OnceLock<JavaChars> = OnceLock::new();
    let chars = CHARS.get_or_init(JavaChars::approximate);
    let mut script = Vec::with_capacity(data.len());
    for (i, chunk) in data.utf8_chunks().enumerate() {
        script.extend(chunk.valid().encode_utf16());
        if !chunk.invalid().is_empty() {
            script.push(0xd800 + u16::try_from(i % 0x800).unwrap_or(0));
        }
    }
    let reading = extract(&script, chars);
    for finding in reading.findings {
        let (Finding::Link { reference, .. } | Finding::Note { reference, .. }) = finding;
        assert!(!reference.is_empty() && reference.len() <= MAX_LITERAL);
    }
});
