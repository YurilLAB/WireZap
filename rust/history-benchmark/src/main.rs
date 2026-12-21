//! Synthetic, offline desktop History benchmark. No session or HTTP requests are needed.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::env;
use std::error::Error;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const ROWS: usize = 4096;
const WARM_UP: usize = 10;
const SAMPLES: usize = 11;

struct Workload {
    name: &'static str,
    op: u8,
    initial: usize,
    values: Vec<i32>,
}

// The permutation keeps row positions distinct from IDs. Include misses in the lookup workload.
fn ids() -> Vec<i32> {
    (0..ROWS).map(|i| (i * 733 % ROWS) as i32 + 200).collect()
}

fn workloads(ids: &[i32]) -> Vec<Workload> {
    let mut jobs = vec![
        Workload {
            name: "append",
            op: b'A',
            initial: 0,
            values: (0..ROWS as i32).collect(),
        },
        Workload {
            name: "lookup",
            op: b'L',
            initial: ROWS,
            values: (0..32768).map(|i| i * 157 % 4608).collect(),
        },
        Workload {
            name: "tags",
            op: b'T',
            initial: 0,
            values: vec![0; 128],
        },
        Workload {
            name: "notes",
            op: b'N',
            initial: 0,
            values: (0..ROWS as i32).collect(),
        },
    ];
    for (name, start) in [("front", 0), ("middle", ROWS / 2), ("tail", ROWS - 64)] {
        jobs.push(Workload {
            name,
            op: b'D',
            initial: ROWS,
            values: ids[start..start + 64].iter().rev().copied().collect(),
        });
    }
    jobs
}

// Derive the expected result from a plain list, independent of the Java row index.
fn expected(job: &Workload, ids: &[i32], tags: &[String]) -> Result<Vec<u8>> {
    let mut rows = ids[..job.initial].to_vec();
    let positions = |rows: &[i32]| {
        rows.iter()
            .enumerate()
            .map(|(i, &id)| (id, i as i32))
            .collect::<BTreeMap<_, _>>()
    };
    let original = positions(&rows);
    let mut bytes = Vec::new();
    for &value in &job.values {
        match job.op {
            b'A' => rows.push(ids[value as usize]),
            b'D' => {
                if let Some(i) = rows.iter().rposition(|&id| id == value) {
                    rows.remove(i);
                }
            }
            b'L' => {
                let index = original.get(&value).copied().unwrap_or(-1);
                bytes.extend(index.to_be_bytes());
            }
            b'N' => bytes.extend(i32::from(value % 3 == 1).to_be_bytes()),
            b'T' => (),
            _ => return Err("unknown operation".into()),
        }
    }
    let text = tags.join(", ");
    bytes.extend(u16::try_from(text.len())?.to_be_bytes());
    bytes.extend(text.as_bytes());
    bytes.extend(i32::try_from(rows.len())?.to_be_bytes());
    for id in &rows {
        bytes.extend(id.to_be_bytes());
    }
    let final_positions = positions(&rows);
    for id in ids {
        let index = final_positions.get(id).copied().unwrap_or(-1);
        bytes.extend(index.to_be_bytes());
    }
    Ok(bytes)
}

// Printable ASCII fixtures have the same encoding in UTF-8 and DataInputStream.readUTF.
fn write_text(input: &mut impl Write, text: &str) -> Result<()> {
    input.write_all(&u16::try_from(text.len())?.to_be_bytes())?;
    input.write_all(text.as_bytes())?;
    Ok(())
}

fn run(input: impl Write, output: impl Read, jobs: &[Workload]) -> Result<()> {
    let mut input = BufWriter::new(input);
    let mut output = BufReader::new(output);
    let ids = ids();
    let tags: Vec<_> = (1..=32).map(|i| format!("group-{i}")).collect();
    input.write_all(&u16::try_from(ids.len())?.to_be_bytes())?;
    for (i, id) in ids.iter().enumerate() {
        input.write_all(&id.to_be_bytes())?;
        write_text(
            &mut input,
            &format!(
                "GET https://example.invalid/history/{id} HTTP/1.1\r\nHost: example.invalid\r\n\r\n"
            ),
        )?;
        write_text(&mut input, if i % 3 == 1 { "reviewed" } else { "" })?;
    }
    input.write_all(&u16::try_from(tags.len())?.to_be_bytes())?;
    for tag in &tags {
        write_text(&mut input, tag)?;
    }
    for job in jobs {
        let expected = expected(job, &ids, &tags)?;
        let mut reply = vec![0; expected.len()];
        let mut samples = Vec::new();
        for trial in 0..WARM_UP + SAMPLES {
            input.write_all(&[job.op])?;
            input.write_all(&u16::try_from(job.initial)?.to_be_bytes())?;
            input.write_all(&u16::try_from(job.values.len())?.to_be_bytes())?;
            for n in &job.values {
                input.write_all(&n.to_be_bytes())?;
            }
            input.flush()?;
            let mut elapsed = [0; 8];
            output.read_exact(&mut elapsed)?;
            let nanos = u64::try_from(i64::from_be_bytes(elapsed))?;
            let mut size = [0; 4];
            output.read_exact(&mut size)?;
            let returned = u32::from_be_bytes(size) as usize;
            if returned != expected.len() {
                return Err(format!(
                    "{} trial {trial} returned {returned} bytes, expected {}",
                    job.name,
                    expected.len()
                )
                .into());
            }
            output.read_exact(&mut reply)?;
            if reply != expected {
                return Err(
                    format!("{} trial {trial} returned incorrect table data", job.name).into(),
                );
            }
            if trial >= WARM_UP {
                samples.push(nanos);
            }
        }
        let raw = samples
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        samples.sort_unstable();
        println!(
            "{},{},{},{},{raw}",
            job.name,
            job.initial,
            job.values.len(),
            samples[SAMPLES / 2]
        );
    }
    input.write_all(&[0])?;
    input.flush()?;
    Ok(())
}

fn main() -> Result<()> {
    let classpath = env::var_os("WIREZAP_HISTORY_CLASSPATH")
        .ok_or("launch with ./gradlew :zap:benchmarkHistory")?;
    let mut paths = Vec::new();
    if let Some(root) = env::var_os("WIREZAP_HISTORY_BASELINE") {
        let root = PathBuf::from(root);
        for file in [
            "org/zaproxy/zap/view/table/DefaultHistoryReferencesTableModel.class",
            "org/zaproxy/zap/view/table/DefaultHistoryReferencesTableEntry.class",
            "org/parosproxy/paros/extension/history/HistoryFilter.class",
            "org/parosproxy/paros/model/HistoryReference.class",
            "org/parosproxy/paros/model/HttpMessageCachedData.class",
        ] {
            if !root.join(file).is_file() {
                return Err(format!("baseline missing {file}").into());
            }
        }
        paths.push(root);
    }
    paths.extend(env::split_paths(&classpath));
    let java = env::var_os("JAVA_HOME").map_or_else(
        || "java".into(),
        |home| PathBuf::from(home).join("bin/java"),
    );
    let mut jobs = workloads(&ids());
    let mut command = Command::new(java);
    command.arg("-Djava.awt.headless=true");
    // Keep the original seven blocks intact, including the first pass in sustained mode.
    let group_size = match env::var("WIREZAP_HISTORY_MODE").as_deref() {
        Err(env::VarError::NotPresent) | Ok("isolated") => 1,
        Ok("batch") => {
            command.arg("-Xbatch");
            jobs.len()
        }
        Ok("shared") => jobs.len(),
        Ok("sustained") => {
            for _ in 1..6 {
                jobs.extend(workloads(&ids()));
            }
            jobs.len()
        }
        _ => {
            return Err("WIREZAP_HISTORY_MODE must be isolated, batch, shared or sustained".into());
        }
    };
    command
        .args(["-Xms256m", "-Xmx512m", "-cp"])
        .arg(env::join_paths(paths)?)
        .arg("org.parosproxy.paros.extension.history.HistoryTableUnitTest")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    println!("workload,initial_rows,operations,median_ns,samples_ns");
    for group in jobs.chunks(group_size) {
        measure(&mut command, group)?;
    }
    Ok(())
}

fn measure(command: &mut Command, jobs: &[Workload]) -> Result<()> {
    let mut child = command.spawn()?;
    let result = run(
        child.stdin.take().ok_or("missing JVM input")?,
        child.stdout.take().ok_or("missing JVM output")?,
        jobs,
    );
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    result?;
    if !status.success() {
        return Err(format!("Java bridge exited with {status}").into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deletion_preserves_order_and_emits_absent_index() -> Result<()> {
        let job = Workload {
            name: "tiny",
            op: b'D',
            initial: 3,
            values: vec![31, 31],
        };
        let mut reply = vec![0, 0];
        for value in [2_i32, 6, 12, 0, -1, 1] {
            reply.extend(value.to_be_bytes());
        }
        assert_eq!(expected(&job, &[6, 31, 12], &[])?, reply);
        Ok(())
    }

    #[test]
    fn lookups_distinguish_order_duplicates_and_misses() -> Result<()> {
        let job = Workload {
            name: "tiny",
            op: b'L',
            initial: 3,
            values: vec![9, 14, 8],
        };
        let mut reply = Vec::new();
        for value in [2_i32, -1, 1] {
            reply.extend(value.to_be_bytes());
        }
        reply.extend(b"\x00\x04a, b");
        for value in [3_i32, 9, 8, 9, 2, 1, 2] {
            reply.extend(value.to_be_bytes());
        }
        assert_eq!(
            expected(&job, &[9, 8, 9], &["a".into(), "b".into()])?,
            reply
        );
        Ok(())
    }

    #[test]
    fn truncated_and_incorrect_replies_fail_the_benchmark() {
        for data in [vec![], vec![0; 8], vec![0; 12], vec![255; 12]] {
            assert!(run(std::io::sink(), &data[..], &workloads(&ids())).is_err());
        }
    }

    #[test]
    fn a_wrong_index_fails_even_when_the_length_is_correct() -> Result<()> {
        let job = Workload {
            name: "lookup",
            op: b'L',
            initial: 1,
            values: vec![200],
        };
        let tags: Vec<_> = (1..=32).map(|i| format!("group-{i}")).collect();
        let mut payload = expected(&job, &ids(), &tags)?;
        // ID 200 is at index zero. Return index one in a complete, correctly framed reply.
        payload[3] = 1;
        let mut reply = 42_i64.to_be_bytes().to_vec();
        reply.extend(u32::try_from(payload.len())?.to_be_bytes());
        reply.extend(payload);
        let result = run(std::io::sink(), &reply[..], &[job]);
        assert!(result.is_err_and(|error| error.to_string().contains("incorrect table data")));
        Ok(())
    }

    #[test]
    fn workload_ids_are_distinct() {
        let distinct = ids().into_iter().collect::<std::collections::HashSet<_>>();
        assert_eq!(distinct.len(), ROWS);
    }
}
