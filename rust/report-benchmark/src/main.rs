//! Black-box checks against the real desktop report reviewer. Only synthetic text crosses stdin.
#![forbid(unsafe_code)]

mod cases;

use std::collections::BTreeMap;
use std::env;
use std::error::Error;
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;
use std::process::{ChildStdin, ChildStdout, Command, Stdio};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

struct Reviewer {
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    line: String,
}

struct Review<'a> {
    ns: u64,
    redaction_matches: bool,
    spans: Vec<&'a str>,
}

impl Reviewer {
    fn write_text(&mut self, text: &str) -> Result<()> {
        self.input
            .write_all(&i32::try_from(text.len())?.to_be_bytes())?;
        self.input.write_all(text.as_bytes())?;
        Ok(())
    }

    fn review(&mut self, text: &str, prior: &str, masked: Option<&str>) -> Result<Review<'_>> {
        self.write_text(text)?;
        self.write_text(prior)?;
        if let Some(expected) = masked {
            self.write_text(expected)?;
        } else {
            self.input.write_all(&(-1_i32).to_be_bytes())?;
        }
        self.input.flush()?;
        self.line.clear();
        self.output.read_line(&mut self.line)?;
        let mut reply = self.line.split_ascii_whitespace();
        let ns = reply.next().ok_or("missing Java result")?.parse()?;
        let redaction_matches = match masked {
            Some(_) => reply.next().ok_or("missing redaction result")?.parse()?,
            None => true,
        };
        Ok(Review {
            ns,
            redaction_matches,
            spans: reply.collect(),
        })
    }
}

#[derive(Debug, Default, PartialEq)]
struct Score {
    cases: usize,
    clean: usize,
    tp: usize,
    fp: usize,
    missed: usize,
    correct_edits: usize,
}

impl Score {
    // A wider, shorter or mislabelled suggestion is both an extra span and a missed one.
    fn record(&mut self, expected: &[String], actual: &[&str], correct_edit: bool) -> bool {
        self.cases += 1;
        self.correct_edits += usize::from(correct_edit);
        self.clean += usize::from(expected.is_empty() && actual.is_empty());
        let mut remaining = actual.to_vec();
        for span in expected {
            if let Some(i) = remaining.iter().position(|s| *s == span) {
                self.tp += 1;
                remaining.swap_remove(i);
            } else {
                self.missed += 1;
            }
        }
        self.fp += remaining.len();
        expected == actual && correct_edit
    }

    fn print(&self, name: &str) {
        println!(
            "{name},{},{},{},{},{},{}",
            self.cases, self.clean, self.tp, self.fp, self.missed, self.correct_edits
        );
    }
}

fn accuracy(reviewer: &mut Reviewer) -> Result<usize> {
    let mut totals = BTreeMap::<_, Score>::new();
    let mut total = Score::default();
    let mut failures = 0;
    for case in cases::corpus() {
        let expected = case.labels(1);
        let review = reviewer.review(&case.text, case.prior, Some(&case.masked))?;
        let group = totals.entry(case.group).or_default();
        group.record(&expected, &review.spans, review.redaction_matches);
        if !total.record(&expected, &review.spans, review.redaction_matches) {
            failures += 1;
            if failures <= 12 {
                eprintln!(
                    "{} #{} expected {expected:?}, got {:?}, correct edit: {}",
                    case.group, group.cases, review.spans, review.redaction_matches
                );
            }
        }
    }
    println!("group,cases,clean_controls,exact_spans,extra_spans,missed_spans,correct_edits");
    for (name, s) in &totals {
        s.print(name);
    }
    total.print("total");
    if totals.is_empty() {
        return Err("empty report corpus".into());
    }
    Ok(failures)
}

fn timings(reviewer: &mut Reviewer) -> Result<()> {
    // Run an equal amount of work each time. Only time find(), excluding startup and IPC.
    const WARM_UP: usize = 12;
    const SAMPLES: usize = 11;
    println!("workload,bytes,findings,median_us,samples_us");
    for case in cases::workloads() {
        let name = case.group;
        let repeats = (256 * 1024) / case.text.len();
        let text = case.text.repeat(repeats);
        let expected = case.labels(repeats);
        let mut samples = Vec::new();
        for i in 0..WARM_UP + SAMPLES {
            let review = reviewer.review(&text, case.prior, None)?;
            if review.spans != expected {
                return Err(
                    format!("{name} iteration {i} differed from the labelled spans").into(),
                );
            }
            if i >= WARM_UP {
                samples.push(review.ns / 1000);
            }
        }
        let mut sorted = samples.clone();
        sorted.sort_unstable();
        println!(
            "{name},{},{},{},{}",
            text.len(),
            expected.len(),
            sorted[sorted.len() / 2],
            samples
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(" ")
        );
    }
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    if !args.is_empty() && args != ["--timings"] {
        return Err("usage: wirezap-report-benchmark [--timings]".into());
    }
    let build = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../zap/build");
    let classes = build.join("classes/java");
    if !classes
        .join("test/org/zaproxy/zap/extension/alert/ReportSensitiveTextUnitTest.class")
        .is_file()
    {
        return Err("compile the Java bridge with ./gradlew :zap:testClasses first".into());
    }
    let mut paths = vec![classes.join("test")];
    if let Some(previous) = env::var_os("WIREZAP_REPORT_BASELINE") {
        let path = Path::new(&previous);
        if !path
            .join("org/zaproxy/zap/extension/alert/ReportSensitiveText.class")
            .is_file()
        {
            return Err("baseline is missing ReportSensitiveText.class".into());
        }
        paths.push(path.to_owned());
    }
    paths.push(classes.join("main"));
    paths.push(build.join("resources/main"));
    let java = env::var_os("JAVA_HOME")
        .map_or_else(|| "java".into(), |home| Path::new(&home).join("bin/java"));
    let mut child = Command::new(java)
        .args(["-Xms128m", "-Xmx512m", "-cp"])
        .arg(env::join_paths(paths)?)
        .arg("org.zaproxy.zap.extension.alert.ReportSensitiveTextUnitTest")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let outcome = (|| -> Result<usize> {
        let mut reviewer = Reviewer {
            input: child.stdin.take().ok_or("no child stdin")?,
            output: BufReader::new(child.stdout.take().ok_or("no child stdout")?),
            line: String::new(),
        };
        let failures = accuracy(&mut reviewer)?;
        if !args.is_empty() {
            timings(&mut reviewer)?;
        }
        reviewer.input.write_all(&(-1_i32).to_be_bytes())?;
        Ok(failures)
    })();
    if outcome.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    let failures = outcome?;
    if !status.success() {
        return Err(io::Error::other(format!("Java adapter exited with {status}")).into());
    }
    if failures != 0 {
        return Err(format!("{failures} reports differed from their labels").into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_duplicate_and_reordered_spans_fail() {
        let mut score = Score::default();
        let expected = ["SECRET:2:9".to_owned(), "EMAIL:15:34".to_owned()];
        assert!(!score.record(
            &expected,
            &["SECRET:2:8", "EMAIL:15:34", "EMAIL:15:34"],
            false
        ));
        assert_eq!((score.tp, score.fp, score.missed), (1, 2, 1));
        assert!(!score.record(&expected, &["EMAIL:15:34", "SECRET:2:9"], true));
        assert!(!score.record(&expected, &["SECRET:2:9", "EMAIL:15:34"], false));
        assert!(!score.record(&[], &["SECRET:2:9"], false));
        assert!(score.record(&[], &[], true));
        assert_eq!(score.clean, 1);
        assert_eq!(score.correct_edits, 2);
    }
}
