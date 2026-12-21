//! Test-only stand-in for the line protocol used by JsCallsUnitTest. Run as `extract`, it is a
//! reader of scripts for the tests of JsExtractor, chosen by the name of its file:
//!
//! - any name: it never answers, for the time limit, and reads its input until the input ends;
//! - a name that ends in `-once`: it answers its first request with no finding, and ends halfway
//!   through its answer to the next (one finding for its first script), for a copy that ends
//!   during a request;
//! - a name that ends in `-stuck`: it reads nothing and runs for a minute whatever its input does,
//!   as a copy busy with a script would, for the copies ZAP stops when it exits.
#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::path::Path;
use std::time::Duration;

/// The units of a chunk of a script in a request of JsExtractor.
const CHUNK: u64 = 8192;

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

fn read_u32(input: &mut impl Read) -> io::Result<u32> {
    let mut bytes = [0; 4];
    input.read_exact(&mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}

fn skip(input: &mut impl Read, count: u64) -> io::Result<()> {
    if io::copy(&mut input.take(count), &mut io::sink())? == count {
        Ok(())
    } else {
        Err(io::ErrorKind::UnexpectedEof.into())
    }
}

/// Reads a request and gives its number of scripts.
fn read_request(input: &mut impl Read) -> io::Result<u32> {
    let scripts = read_u32(input)?;
    for _ in 0..scripts {
        let mut left = u64::from(read_u32(input)?);
        while left > 0 {
            let units = left.min(CHUNK);
            let mut kind = [0; 1];
            input.read_exact(&mut kind)?;
            skip(input, if kind[0] == 0 { units } else { 2 * units })?;
            left -= units;
        }
    }
    Ok(scripts)
}

/// Answers the first request with no finding for each script; of the next, it answers the first
/// script alone, with a link to `/partial`, and ends.
fn extract_once(mut input: impl Read, mut output: impl Write) -> io::Result<()> {
    // The JVM's character classes: magic, version, flag and six sets of 8192 bytes, then the
    // supplementary ranges and the upper-case map.
    skip(&mut input, 9 + 6 * CHUNK)?;
    let ranges = read_u32(&mut input)?;
    skip(&mut input, 8 * u64::from(ranges))?;
    for _ in 0..read_u32(&mut input)? {
        let mut entry = [0; 5];
        input.read_exact(&mut entry)?;
        skip(&mut input, u64::from(entry[4]))?;
    }
    output.write_all(b"WZJX")?;
    output.write_all(&1u32.to_le_bytes())?;
    output.flush()?;
    for _ in 0..read_request(&mut input)? {
        output.write_all(&[0; 8])?;
    }
    output.flush()?;
    read_request(&mut input)?;
    // No long literal, one finding: a link, its address, and an empty method and labels.
    output.write_all(&[0, 0, 0, 0, 1, 0, 0, 0, 1])?;
    let partial: Vec<u16> = "/partial".encode_utf16().collect();
    output.write_all(&u32::try_from(partial.len()).unwrap_or(0).to_le_bytes())?;
    for unit in partial {
        output.write_all(&unit.to_le_bytes())?;
    }
    output.write_all(&[0; 8])?;
    output.flush()
}

fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == "extract" {
        let exe = std::env::current_exe()?;
        let name = exe
            .file_stem()
            .map(|s| s.to_string_lossy())
            .unwrap_or_default();
        if name.ends_with("-stuck") {
            std::thread::sleep(Duration::from_secs(60));
            return Ok(());
        }
        if name.ends_with("-once") {
            return extract_once(io::stdin().lock(), io::stdout().lock());
        }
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
    fn a_reader_that_answers_once_answers_each_script_then_ends() -> io::Result<()> {
        let mut input = vec![b'W', b'Z', b'J', b'X', 1, 0, 0, 0, 1];
        input.extend(std::iter::repeat_n(0, 6 * 8192));
        // One range, one upper-case entry of two letters.
        input.extend(1u32.to_le_bytes());
        input.extend([0; 8]);
        input.extend(1u32.to_le_bytes());
        input.extend([0xdf, 0, 0, 0, 2, b'S', b'S']);
        // Two scripts: 8193 units of Latin-1 in two chunks, and 2 units of UTF-16.
        input.extend(2u32.to_le_bytes());
        input.extend(8193u32.to_le_bytes());
        input.push(0);
        input.extend(std::iter::repeat_n(b'x', 8192));
        input.push(0);
        input.push(b'y');
        input.extend(2u32.to_le_bytes());
        input.push(1);
        input.extend([0x2d, 0x4e, 0x2d, 0x4e]);
        // The next request, of two empty scripts, which it answers in part.
        input.extend(2u32.to_le_bytes());
        input.extend([0; 8]);
        let mut output = Vec::new();
        extract_once(input.as_slice(), &mut output)?;
        let mut expected = b"WZJX\x01\x00\x00\x00".to_vec();
        expected.extend([0; 16]);
        expected.extend([0, 0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0]);
        expected.extend("/partial".encode_utf16().flat_map(u16::to_le_bytes));
        expected.extend([0; 8]);
        assert_eq!(output, expected);
        // A request cut short is an error, and gets no answer.
        let mut output = Vec::new();
        assert!(extract_once(&input[..100], &mut output).is_err());
        assert!(output.is_empty());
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
