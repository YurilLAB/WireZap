//! Test-only stand-in for the line protocol used by JsCallsUnitTest. Run as `extract`, it is a
//! reader of scripts that never answers, for the time limit of JsExtractor: it reads its input
//! until the input ends.
#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Write};
use std::path::Path;

fn serve(
    mode: &str,
    template: &str,
    input: impl BufRead,
    mut output: impl Write,
    mut log: impl Write,
) -> io::Result<()> {
    for (index, line) in input.lines().enumerate() {
        let line = line?;
        writeln!(log, "{line}")?;
        match mode {
            "silent" => continue,
            "once" if index > 0 => break,
            "garbage" => writeln!(output, "this is not json")?,
            "flood" => io::copy(&mut io::repeat(b'x'), &mut output).map(|_| ())?,
            "answer" | "once" | "partial" => {
                let request: serde_json::Value = serde_json::from_str(&line)?;
                let id = request["id"].as_u64().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "missing numeric request id")
                })?;
                let reply = template.replace("%ID%", &id.to_string());
                if mode == "partial" {
                    output.write_all(&reply.as_bytes()[..reply.len() / 2])?;
                    return output.flush();
                }
                writeln!(output, "{reply}")?;
            }
            _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "unknown mode")),
        }
        output.flush()?;
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == "extract" {
        return io::copy(&mut io::stdin().lock(), &mut io::sink()).map(|_| ());
    }
    let [mode, template, log] = args.as_slice() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected MODE TEMPLATE LOG",
        ));
    };
    let mode = mode.to_string_lossy();
    match mode.as_ref() {
        "exit" => return Ok(()),
        "deaf" => loop {
            std::thread::park();
        },
        _ => {}
    }
    serve(
        &mode,
        &fs::read_to_string(Path::new(template))?,
        io::stdin().lock(),
        io::stdout().lock(),
        OpenOptions::new().create(true).append(true).open(log)?,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn responses_and_request_log() -> io::Result<()> {
        let first = "{\"id\":17}\n";
        let input = format!("{first}{{\"id\":42}}\n");
        for (mode, expected) in [
            ("answer", "id17\nid42\n"),
            ("once", "id17\n"),
            ("silent", ""),
            ("garbage", "this is not json\nthis is not json\n"),
            ("partial", "id"),
        ] {
            let mut output = Vec::new();
            let mut log = Vec::new();
            serve(mode, "id%ID%", input.as_bytes(), &mut output, &mut log)?;
            assert_eq!(output, expected.as_bytes(), "{mode}");
            let expected_log = if mode == "partial" { first } else { &input };
            assert_eq!(log, expected_log.as_bytes(), "{mode}");
        }
        Ok(())
    }

    #[test]
    fn malformed_requests_never_produce_a_reply() {
        for input in ["{", "{}", r#"{"id":"17"}"#] {
            let mut output = Vec::new();
            assert!(serve("answer", "%ID%", input.as_bytes(), &mut output, io::sink()).is_err());
            assert!(output.is_empty());
        }
    }
}
