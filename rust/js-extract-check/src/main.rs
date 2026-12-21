//! Checks `wirezap-js-calls extract`, the Adaptive Spider's reader of scripts, against the Java
//! reader it replaced: the Java class `JsExtractor` of the last commit that had it, compiled from
//! git. Both read the same scripts through the same bridge, a `main` in the test class
//! `CrawlPartsUnitTest`, in two JVMs; every call either made to the crawl must be the same, in the
//! same order. With `--timings` it also times both and measures what they allocate.
//!
//! Run from `rust/` after `./gradlew :zap:testClasses :zap:writeTestRuntimeClasspath` and
//! `cargo build --locked`:
//!
//! ```text
//! cargo run --locked -p wirezap-js-extract-check -- [--cases N] [--seed S] [--corpus DIR]...
//!     [--timings] [--program PATH] [--baseline CLASSES]
//! ```

#![forbid(unsafe_code)]

use std::env;
use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// The last commit with the Java reader of scripts.
const BASELINE_COMMIT: &str = "856994892d6fdf3be50bb43b7487f8a3f6b3907c";
const SOURCE: &str =
    "zap/src/main/java/org/zaproxy/zap/extension/adaptivespider/crawl/JsExtractor.java";
const CLASS: &str = "org/zaproxy/zap/extension/adaptivespider/crawl/JsExtractor.class";
const BRIDGE: &str = "org.zaproxy.zap.extension.adaptivespider.crawl.CrawlPartsUnitTest";

/// A JVM running the bridge.
struct Bridge {
    child: Child,
    input: BufWriter<ChildStdin>,
    output: BufReader<ChildStdout>,
}

/// What one reading gave.
#[derive(PartialEq, Eq)]
struct Answer {
    nanos: u64,
    allocated: u64,
    long_literals: u32,
    calls: Vec<String>,
}

impl Bridge {
    fn start(classpath: &[PathBuf], program: Option<&Path>) -> Result<Self> {
        let java = env::var_os("JAVA_HOME")
            .map_or_else(|| "java".into(), |home| Path::new(&home).join("bin/java"));
        let mut command = Command::new(java);
        command.args(["-Xms256m", "-Xmx1g"]);
        if let Some(program) = program {
            let mut property = OsString::from("-Dwirezap.jsExtract=");
            property.push(program);
            command.arg(property);
        }
        let mut child = command
            .arg("-cp")
            .arg(env::join_paths(classpath)?)
            .arg(BRIDGE)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let input = BufWriter::with_capacity(1 << 16, child.stdin.take().ok_or("no stdin")?);
        let output = BufReader::with_capacity(1 << 16, child.stdout.take().ok_or("no stdout")?);
        Ok(Self {
            child,
            input,
            output,
        })
    }

    fn read(&mut self, scripts: &[Vec<u16>], batch: bool) -> Result<Answer> {
        self.input.write_all(&[1, u8::from(batch)])?;
        write_u32(&mut self.input, scripts.len())?;
        for script in scripts {
            write_units(&mut self.input, script)?;
        }
        self.input.flush()?;
        let nanos = read_u64(&mut self.output)?;
        let allocated = read_u64(&mut self.output)?;
        let long_literals = read_u32(&mut self.output)?;
        let count = read_u32(&mut self.output)?;
        let mut calls = Vec::new();
        for _ in 0..count {
            calls.push(read_text(&mut self.output)?);
        }
        Ok(Answer {
            nanos,
            allocated,
            long_literals,
            calls,
        })
    }

    fn version(&mut self) -> Result<String> {
        self.input.write_all(&[3])?;
        self.input.flush()?;
        read_text(&mut self.output)
    }

    fn children(&mut self) -> Result<Vec<u32>> {
        self.input.write_all(&[2])?;
        self.input.flush()?;
        let count = read_u32(&mut self.output)?;
        (0..count).map(|_| read_u32(&mut self.output)).collect()
    }

    fn stop(mut self) -> Result<()> {
        self.input.write_all(&[0])?;
        self.input.flush()?;
        drop(self.input);
        let status = self.child.wait()?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("the bridge ended with {status}").into())
        }
    }
}

fn write_u32(out: &mut impl Write, n: usize) -> Result<()> {
    out.write_all(&u32::try_from(n)?.to_le_bytes())?;
    Ok(())
}

fn write_units(out: &mut impl Write, units: &[u16]) -> Result<()> {
    write_u32(out, units.len())?;
    let mut bytes = Vec::with_capacity(units.len() * 2);
    for u in units {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    out.write_all(&bytes)?;
    Ok(())
}

fn read_u32(input: &mut impl Read) -> Result<u32> {
    let mut b = [0; 4];
    input.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn read_u64(input: &mut impl Read) -> Result<u64> {
    let mut b = [0; 8];
    input.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

fn read_text(input: &mut impl Read) -> Result<String> {
    let n = usize::try_from(read_u32(input)?)?;
    let mut bytes = vec![0; n * 2];
    input.read_exact(&mut bytes)?;
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .collect();
    // Lone surrogates are kept visible: two different ones must not compare equal.
    Ok(char::decode_utf16(units)
        .map(|r| {
            r.map_or_else(
                |e| format!("\\u{{{:04x}}}", e.unpaired_surrogate()),
                String::from,
            )
        })
        .collect())
}

/// A small, fast generator: xorshift64*.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n.max(1)).unwrap_or(1)).unwrap_or(0)
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> Option<&'a T> {
        items.get(self.below(items.len()))
    }
}

/// What a script does before an address: calls, assignments and look-alikes of them.
const BEFORE: &[&str] = &[
    "fetch(",
    "fetch (",
    "fetch(\u{2028}",
    "fetch(\u{85}",
    "fetch( \u{2029}",
    "fetch(\r\n",
    "axios(",
    "axios.get(",
    "axios.post (",
    "axios.delete(",
    "axios.request(",
    "axios.foo(",
    "$.get(",
    "$.getJSON(",
    "$.post(",
    "$.ajax(",
    "window.open(",
    "location.assign(",
    "location.replace(",
    "location = ",
    "location.href=",
    "xlocation = ",
    "a.href = ",
    "a.setAttribute('href', ",
    "a.setAttribute( \"href\" ,",
    "x.open('POST', ",
    "x.open(\"get\" ,",
    "req.open( 'unknown',",
    "x.open('P0ST', ",
    "prefetch(",
    "_fetch(",
    "1fetch(",
    "\u{e9}fetch(",
    "\u{301}fetch(",
    "a\u{301}fetch(",
    "1\u{300}\u{301}fetch(",
    "\u{1d400}fetch(",
    "\u{660}fetch(",
    "\u{feff}fetch(",
    "\u{870}fetch(",
    "{url: ",
    "{ 'url' : ",
    "{\"url\":",
    ", url:",
    "x url:",
    "url:",
    "+",
    " + ",
    "return ",
    "var p = ",
    "(",
    "[",
    ",",
    "=",
    ":",
];

/// Addresses and other string contents.
const CONTENT: &[&str] = &[
    "/api/items",
    "/api/v1/exhibits/",
    "/graphql",
    "/GQL?x=1",
    "/a/gqlx",
    "/x/graphql/y",
    "https://h/graphql\u{2028}",
    "https://h/a b",
    "http://x",
    "https://cdn.test/lib.js",
    "http://",
    "//cdn/x",
    "rel/path?q=1&b=2",
    "lamp-room",
    "/a/${id}/b",
    "/a/${x{y}}/b",
    "${base}/users",
    "${base}",
    "/a/${never",
    "/p?a=b?c",
    "/%7e~x",
    "/a\u{2028}",
    "/\u{e9}",
    "",
    "/",
    "x",
    "/a\\'b",
    "POST",
    "app.js.map",
];

/// Options and settings after an address.
const AFTER: &[&str] = &[
    ")",
    ", {method: 'POST'})",
    ", { 'method' : \"delete\" })",
    ", {type:'put'})",
    ", {...o})",
    ", {...o, method:'GET'})",
    ", {method})",
    ", {method() {}})",
    ", opts)",
    ", {headers:{a:1}, method: `PATCH`})",
    ", {method: `${m}`})",
    ", {method: ' po\u{17f}t '})",
    ", {method: '\u{fb06}'})",
    ", {method: 'pOsT'})",
    ", {method: '\u{131}d'})",
    ", {method: 'DEL\u{2028}ETE'})",
    ", {method: 'get', method: 'put'})",
    ", {/* c */ method: 'patch' // x\n})",
    ", {data: {method: 'PUT'}})",
    ", type: 'POST'}",
    ", method: 'delete'}",
    ", 'type': \"put\" }",
    ")\n",
    " + id)",
    "+ x",
    ";",
    "",
];

/// Everything else: structure, comments, regular expressions, divisions and noise.
const OTHER: &[&str] = &[
    ";",
    "\n",
    "\r\n",
    "\r",
    "\u{2028}",
    "\u{85}",
    " ",
    "\t",
    "\u{b}",
    "\u{1c}",
    "\u{a0}",
    "\u{2007}",
    "\u{3000}",
    "\u{180e}",
    "/* comment */",
    "/* never closed",
    "// line\n",
    "//# sourceMappingURL=app.js.map\n",
    "//@ sourceMappingURL = b.js.map",
    "//# sourceMappingURL=\n",
    "//#sourceMappingURL\t=\tx.map\r\n",
    "return /re[/]x/gi.test(s)",
    "x = a / b / c",
    "typeof /x/",
    "=> /y/",
    "(/z\\//)",
    "/[\"'&<>]/g",
    "a++ / 2",
    "await /a'b/",
    "'\\''",
    "\"\\\"\"",
    "`multi\nline ${a} /x`",
    "'unterminated",
    "\"line\nbreak\"",
    "{",
    "}",
    "[",
    "]",
    "(",
    ")",
    ",",
    ":",
    "...",
    "?",
    "!",
    "&&",
    "||",
    "=>",
    "return",
    "in",
    "instanceof",
    "x",
    "\u{e9}",
    "\u{301}",
    "_",
    "$",
    "$.",
    "1",
    "a.b",
];

/// Single code units that strings cannot hold: lone surrogates and a pair split apart.
const UNITS: &[u16] = &[0xd800, 0xdc00, 0xdbff, 0xdfff, 0xd835, 0xdc00];

fn push(script: &mut Vec<u16>, text: &str) {
    script.extend(text.encode_utf16());
}

fn script(rng: &mut Rng) -> Vec<u16> {
    let mut s = Vec::new();
    for _ in 0..1 + rng.below(40) {
        match rng.below(100) {
            0..=39 => {
                // An address where a script uses it.
                push(&mut s, rng.pick(BEFORE).copied().unwrap_or(""));
                let quote = *rng.pick(&["'", "\"", "`", "'"]).unwrap_or(&"'");
                push(&mut s, quote);
                push(&mut s, rng.pick(CONTENT).copied().unwrap_or(""));
                if rng.below(10) > 0 {
                    push(&mut s, quote);
                }
                push(&mut s, rng.pick(AFTER).copied().unwrap_or(""));
            }
            40..=84 => push(&mut s, rng.pick(OTHER).copied().unwrap_or("")),
            85..=89 => s.extend(rng.pick(UNITS).copied()),
            90..=93 => {
                // A literal near the length limit.
                let quote = *rng.pick(&["'", "\"", "`"]).unwrap_or(&"'");
                push(&mut s, quote);
                let n = 2040 + rng.below(20);
                s.extend(std::iter::repeat_n(u16::from(b'a'), n));
                push(&mut s, quote);
            }
            _ => {
                // A unit from anywhere.
                s.push(u16::try_from(rng.next() & 0xffff).unwrap_or(0));
            }
        }
    }
    s
}

fn case(rng: &mut Rng) -> Vec<Vec<u16>> {
    (0..1 + rng.below(6))
        .map(|_| {
            if rng.below(20) == 0 {
                Vec::new()
            } else {
                script(rng)
            }
        })
        .collect()
}

/// The `.js`, `.mjs` and `.cjs` files under a folder.
fn corpus(dir: &Path, found: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            corpus(&path, found)?;
        } else if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| matches!(e, "js" | "mjs" | "cjs"))
        {
            found.push(path);
        }
    }
    Ok(())
}

struct Options {
    cases: usize,
    seed: u64,
    corpus: Vec<PathBuf>,
    timings: bool,
    program: Option<PathBuf>,
    baseline: Option<PathBuf>,
}

fn options() -> Result<Options> {
    let mut o = Options {
        cases: 20_000,
        seed: 1,
        corpus: Vec::new(),
        timings: false,
        program: None,
        baseline: None,
    };
    let mut args = env::args_os().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{arg:?} needs a value"));
        match arg.to_str() {
            Some("--cases") => o.cases = value()?.to_string_lossy().parse()?,
            Some("--seed") => o.seed = value()?.to_string_lossy().parse()?,
            Some("--corpus") => o.corpus.push(value()?.into()),
            Some("--program") => o.program = Some(value()?.into()),
            Some("--baseline") => o.baseline = Some(value()?.into()),
            Some("--timings") => o.timings = true,
            _ => {
                return Err(concat!(
                    "usage: wirezap-js-extract-check [--cases N] [--seed S] [--corpus DIR]... ",
                    "[--timings] [--program PATH] [--baseline CLASSES]"
                )
                .into());
            }
        }
    }
    Ok(o)
}

/// Compiles the Java reader of [`BASELINE_COMMIT`] into `dir`.
fn baseline(root: &Path, main_classes: &Path, dir: &Path) -> Result<PathBuf> {
    let shown = Command::new("git")
        .args(["show", &format!("{BASELINE_COMMIT}:{SOURCE}")])
        .current_dir(root)
        .output()?;
    if !shown.status.success() {
        return Err(format!(
            "git show {BASELINE_COMMIT} failed: fetch it first (git fetch --depth=1 origin {BASELINE_COMMIT})"
        )
        .into());
    }
    let source = dir.join("JsExtractor.java");
    fs::write(&source, &shown.stdout)?;
    let classes = dir.join("classes");
    let javac = env::var_os("JAVA_HOME")
        .map_or_else(|| "javac".into(), |home| Path::new(&home).join("bin/javac"));
    let status = Command::new(javac)
        .args(["--release", "17", "-nowarn", "-encoding", "UTF-8", "-d"])
        .arg(&classes)
        .arg("-cp")
        .arg(main_classes)
        .arg(&source)
        .status()?;
    if !status.success() || !classes.join(CLASS).is_file() {
        return Err("the Java reader of scripts did not compile".into());
    }
    Ok(classes)
}

fn exe(name: &str) -> String {
    if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    }
}

fn main() -> Result<()> {
    let o = options()?;
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let build = root.join("zap/build");
    let classes = build.join("classes/java");
    let listed = build.join("test-runtime-classpath.txt");
    if !classes
        .join("test/org/zaproxy/zap/extension/adaptivespider/crawl/CrawlPartsUnitTest.class")
        .is_file()
        || !listed.is_file()
    {
        return Err(
            "compile the Java bridge with ./gradlew :zap:testClasses :zap:writeTestRuntimeClasspath first"
                .into(),
        );
    }
    let shared: Vec<PathBuf> = env::split_paths(fs::read_to_string(&listed)?.trim()).collect();
    let target = root.join("rust/target");
    let program = o.program.clone().unwrap_or_else(|| {
        let release = target.join("release").join(exe("wirezap-js-calls"));
        if o.timings && release.is_file() {
            release
        } else {
            target.join("debug").join(exe("wirezap-js-calls"))
        }
    });
    if !program.is_file() {
        return Err(format!(
            "{} is missing: cargo build -p wirezap-js-calls",
            program.display()
        )
        .into());
    }
    let scratch = env::temp_dir().join(format!("wirezap-js-extract-check-{}", std::process::id()));
    fs::create_dir_all(&scratch)?;
    let outcome = (|| -> Result<bool> {
        let old = match &o.baseline {
            Some(dir) => dir.clone(),
            None => baseline(&root, &classes.join("main"), &scratch)?,
        };
        // The Java reader first, so it is the JsExtractor the bridge loads.
        let mut old_path = vec![old];
        old_path.extend(shared.iter().cloned());
        let start = |path: &[PathBuf], program: Option<&Path>| Bridge::start(path, program);
        let mut java = start(&old_path, None)?;
        let mut rust = start(&shared, Some(&program))?;
        println!("Java {} against {}", java.version()?, program.display());
        let mut files = Vec::new();
        for dir in &o.corpus {
            corpus(dir, &mut files)?;
        }
        files.sort();
        let scripts: Vec<Vec<u16>> = files
            .iter()
            .map(|f| fs::read(f).map(|b| String::from_utf8_lossy(&b).encode_utf16().collect()))
            .collect::<std::io::Result<_>>()?;
        let same = compare(&mut java, &mut rust, &o, &files, &scripts)?;
        java.stop()?;
        rust.stop()?;
        if same && o.timings {
            timings(&old_path, &shared, &program, &files, &scripts)?;
        }
        Ok(same)
    })();
    let _ = fs::remove_dir_all(&scratch);
    if outcome? {
        Ok(())
    } else {
        Err("the readers differ".into())
    }
}

/// Reads every case with both, and with the new reader in one request too.
fn compare(
    java: &mut Bridge,
    rust: &mut Bridge,
    o: &Options,
    files: &[PathBuf],
    scripts: &[Vec<u16>],
) -> Result<bool> {
    let mut rng = Rng(o.seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let mut differences = 0;
    let mut calls = 0;
    let mut checked = 0;
    let generated = (0..o.cases).map(|i| (format!("case {i}"), case(&mut rng)));
    let real = files
        .iter()
        .zip(scripts)
        .map(|(f, s)| (f.display().to_string(), vec![s.clone()]));
    for (name, case) in generated.chain(real) {
        let expected = java.read(&case, false)?;
        for batch in [false, true] {
            let got = rust.read(&case, batch)?;
            if got.long_literals != expected.long_literals || got.calls != expected.calls {
                differences += 1;
                if differences <= 5 {
                    println!("DIFFERENT {name} (one request: {batch})");
                    for (i, s) in case.iter().enumerate() {
                        let text: String = char::decode_utf16(s.iter().copied())
                            .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
                            .collect();
                        println!("  script {i}: {}", text.escape_debug());
                    }
                    println!(
                        "  Java: {} long, {:?}",
                        expected.long_literals, expected.calls
                    );
                    println!("  Rust: {} long, {:?}", got.long_literals, got.calls);
                }
            }
        }
        calls += expected.calls.len();
        checked += 1;
    }
    println!(
        "{checked} cases ({} generated with seed {}, {} files), {calls} calls to the crawl each: {}",
        o.cases,
        o.seed,
        files.len(),
        if differences == 0 {
            "identical".to_owned()
        } else {
            format!("{differences} readings differ")
        }
    );
    Ok(differences == 0)
}

/// Large scripts for the timings when no corpus is given: generated cases joined to about 1 MiB.
fn bundles() -> Vec<Vec<u16>> {
    let mut rng = Rng(0x5eed);
    (0..8)
        .map(|_| {
            let mut s = Vec::new();
            while s.len() < 1 << 20 {
                for part in case(&mut rng) {
                    s.extend(part);
                    s.push(u16::from(b'\n'));
                }
            }
            s
        })
        .collect()
}

/// One pass over the scripts: total nanoseconds, bytes allocated and each script's nanoseconds.
fn pass(bridge: &mut Bridge, scripts: &[Vec<u16>]) -> Result<(u64, u64, Vec<u64>)> {
    let mut nanos = 0;
    let mut allocated = 0;
    let mut each = Vec::new();
    for s in scripts {
        let a = bridge.read(std::slice::from_ref(s), false)?;
        nanos += a.nanos;
        allocated += a.allocated;
        each.push(a.nanos);
    }
    Ok((nanos, allocated, each))
}

/// The peak memory of a process, in bytes, where the system tells it.
fn peak_memory(pid: u32) -> Option<u64> {
    if cfg!(windows) {
        let out = Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                &format!("(Get-Process -Id {pid}).PeakWorkingSet64"),
            ])
            .output()
            .ok()?;
        String::from_utf8_lossy(&out.stdout).trim().parse().ok()
    } else {
        let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
        let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
        Some(kb * 1024)
    }
}

fn timings(
    old_path: &[PathBuf],
    shared: &[PathBuf],
    program: &Path,
    files: &[PathBuf],
    scripts: &[Vec<u16>],
) -> Result<()> {
    let generated;
    let (scripts, what) = if scripts.is_empty() {
        generated = bundles();
        (
            generated.as_slice(),
            "8 generated scripts of about 1 MiB".to_owned(),
        )
    } else {
        (scripts, format!("{} files", files.len()))
    };
    let chars: usize = scripts.iter().map(Vec::len).sum();
    let mib = |n: usize| n as f64 / f64::from(1 << 20);
    println!(
        "\nTimings: {what}, {:.1} MiB of UTF-16 text ({chars} code units)",
        mib(chars * 2)
    );
    println!(
        "| Reader | First pass, fresh JVM (ms) | Warm pass, best of 5 (ms) | MB/s warm | Allocated by the JVM per pass (MB) |"
    );
    println!("|---|---:|---:|---:|---:|");
    let mut rows = Vec::new();
    for (name, path, prog) in [
        ("Java (JsExtractor)", old_path, None),
        ("Rust (wirezap-js-calls extract)", shared, Some(program)),
    ] {
        let mut bridge = Bridge::start(path, prog)?;
        let (cold, _, _) = pass(&mut bridge, scripts)?;
        for _ in 0..3 {
            pass(&mut bridge, scripts)?;
        }
        let mut best = vec![u64::MAX; scripts.len()];
        let mut allocated = 0;
        for _ in 0..5 {
            let (_, a, each) = pass(&mut bridge, scripts)?;
            allocated = a;
            for (b, e) in best.iter_mut().zip(each) {
                *b = (*b).min(e);
            }
        }
        let warm: u64 = best.iter().sum();
        // A page's inline scripts and handlers: the cost of one request for a small page.
        let page: Vec<Vec<u16>> = (0..40)
            .map(|i| {
                format!("doThing(this, {i}); return false")
                    .encode_utf16()
                    .collect()
            })
            .chain((0..2).map(|_| {
                "fetch('/api/items').then(r => r.json()); var x = '/static/app.js';\n"
                    .repeat(20)
                    .encode_utf16()
                    .collect()
            }))
            .collect();
        let mut small = Vec::new();
        for i in 0..400 {
            let a = bridge.read(&page, prog.is_some())?;
            if i >= 100 {
                small.push(a.nanos);
            }
        }
        small.sort_unstable();
        let small = small.get(small.len() / 2).copied().unwrap_or(0);
        let peak = bridge.children()?.into_iter().filter_map(peak_memory).max();
        bridge.stop()?;
        let ms = |n: u64| n as f64 / 1e6;
        println!(
            "| {name} | {:.1} | {:.1} | {:.1} | {:.1} |",
            ms(cold),
            ms(warm),
            (chars * 2) as f64 / 1e6 / (warm as f64 / 1e9),
            allocated as f64 / 1e6
        );
        rows.push((name, small, peak));
    }
    println!(
        "\n| Reader | One small page: 40 handlers and 2 scripts, median (µs) | Peak memory of the reader process (MB) |"
    );
    println!("|---|---:|---:|");
    for (name, small, peak) in rows {
        println!(
            "| {name} | {:.0} | {} |",
            small as f64 / 1e3,
            peak.map_or_else(|| "none".to_owned(), |p| format!("{:.1}", p as f64 / 1e6))
        );
    }
    Ok(())
}
