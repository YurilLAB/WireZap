//! An installed WireZap carries the program and its Adaptive Spider uses it.
//!
//! Name the installed WireZap folder in `WIREZAP_INSTALLED`, and run this on the machine it was
//! built for: `cargo test --test installed -- --nocapture`. Without it the test checks nothing.
//! The daemons' homes and logs, and the report `installed.json`, go in `WIREZAP_INSTALLED_WORK`,
//! or in a folder under the system's temporary folder.
//!
//! It checks the files, then starts the installed WireZap twice as a daemon on loopback against a
//! small site the test serves:
//!
//! 1. as installed: the crawl must request the address that only a script builds (`fetch(base +
//!    '/' + name + '.json')`, written whole nowhere), which only the analyser of scripts finds;
//! 2. with the installation's `tools` folder renamed: the same crawl must not request it, so the
//!    first crawl's request came from the program in `tools` and from nothing else.
//!
//! The folder is renamed back afterwards, even when a check fails. The daemon runs with
//! `-silent`, so WireZap makes no request beyond loopback.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// The address the console's script builds: no literal in the page or the script holds it whole.
const HIDDEN: &str = "/svc/catalog.json";

const SCRIPT: &str = "var base = '/s' + 'vc';\n\
                      function load(name) { return fetch(base + '/' + name + '.json'); }\n\
                      load('cata' + 'log');\n";

fn page(path: &str) -> Option<(&'static str, &'static str)> {
    match path {
        "/" => Some((
            "text/html; charset=utf-8",
            "<!DOCTYPE html><html><head><title>Console</title>\
             <script src=\"/static/console.js\"></script></head>\
             <body><a href=\"/about\">About</a></body></html>",
        )),
        "/about" => Some((
            "text/html; charset=utf-8",
            "<!DOCTYPE html><html><body><p>About</p></body></html>",
        )),
        "/static/console.js" => Some(("application/javascript", SCRIPT)),
        HIDDEN => Some(("application/json", "{\"items\": []}")),
        _ => None,
    }
}

/// The path of a request target, in origin form or absolute form.
fn path_of(target: &str) -> String {
    let rest = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
        .map_or(target, |r| r.find('/').map_or("/", |i| &r[i..]));
    let end = rest.find(['?', '#']).unwrap_or(rest.len());
    rest[..end].to_string()
}

/// The site the crawls read; it records the path of every request.
struct Site {
    address: SocketAddr,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Site {
    fn start() -> Site {
        let listener = TcpListener::bind("127.0.0.1:0").expect("the site's port");
        let address = listener.local_addr().expect("the site's address");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&requests);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let log = Arc::clone(&log);
                thread::spawn(move || serve(stream, &log));
            }
        });
        Site { address, requests }
    }

    fn url(&self) -> String {
        format!("http://{}/", self.address)
    }

    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.requests.lock().unwrap())
    }
}

/// Answers one request and closes the connection.
fn serve(stream: TcpStream, log: &Mutex<Vec<String>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let Ok(reading) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(reading);
    let mut line = String::new();
    if reader.read_line(&mut line).unwrap_or(0) == 0 {
        return;
    }
    let path = path_of(line.split_whitespace().nth(1).unwrap_or("/"));
    loop {
        let mut header = String::new();
        match reader.read_line(&mut header) {
            Ok(0) | Err(_) => break,
            Ok(_) if header.trim_end().is_empty() => break,
            Ok(_) => {}
        }
    }
    log.lock().unwrap().push(path.clone());
    let (status, kind, body) = match page(&path) {
        Some((kind, body)) => ("200 OK", kind, body),
        None => ("404 Not Found", "text/html; charset=utf-8", "Not found"),
    };
    let mut stream = stream;
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.flush();
}

fn encode(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// A body sent in chunks, joined.
fn unchunk(mut body: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let end = body
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("a chunk without its size")?;
        let size = std::str::from_utf8(&body[..end]).map_err(|e| e.to_string())?;
        let size = usize::from_str_radix(size.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|e| e.to_string())?;
        body = &body[end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if body.len() < size {
            return Err("a chunk cut short".into());
        }
        out.extend_from_slice(&body[..size]);
        body = body.get(size + 2..).unwrap_or(&[]);
    }
}

/// One daemon start of the installed WireZap, with a home of its own.
struct Zap {
    process: Child,
    port: u16,
}

impl Zap {
    fn start(jar: &Path, home: &Path, log: &Path) -> Zap {
        let port = TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .expect("a free port")
            .port();
        let out = File::create(log).unwrap_or_else(|e| panic!("{}: {e}", log.display()));
        let err = out.try_clone().expect("the log");
        let process = Command::new(java())
            // 512 MiB: enough for this site, and within what a 32-bit Java can reserve.
            .arg("-Xmx512m")
            .arg("-jar")
            .arg(jar)
            .args(["-daemon", "-silent", "-dir"])
            .arg(home)
            .args(["-host", "127.0.0.1", "-port", &port.to_string()])
            .args(["-config", "api.disablekey=true"])
            .current_dir(jar.parent().expect("the installation"))
            .stdin(Stdio::null())
            .stdout(out)
            .stderr(err)
            .spawn()
            .unwrap_or_else(|e| panic!("{}: {e}", java().display()));
        Zap { process, port }
    }

    /// Calls the API and returns its JSON answer.
    fn api(&self, path: &str, params: &[(&str, &str)], timeout: Duration) -> Result<Value, String> {
        let query: Vec<String> = params
            .iter()
            .map(|(k, v)| format!("{}={}", encode(k), encode(v)))
            .collect();
        let target = if query.is_empty() {
            format!("/JSON/{path}/")
        } else {
            format!("/JSON/{path}/?{}", query.join("&"))
        };
        let address = SocketAddr::from(([127, 0, 0, 1], self.port));
        let mut stream =
            TcpStream::connect_timeout(&address, timeout).map_err(|e| e.to_string())?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|e| e.to_string())?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|e| e.to_string())?;
        write!(
            stream,
            "GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            self.port
        )
        .map_err(|e| e.to_string())?;
        let mut reader = BufReader::new(stream);
        let mut status = String::new();
        reader.read_line(&mut status).map_err(|e| e.to_string())?;
        let mut length = None;
        let mut chunked = false;
        loop {
            let mut header = String::new();
            if reader.read_line(&mut header).map_err(|e| e.to_string())? == 0 {
                break;
            }
            let header = header.trim_end();
            if header.is_empty() {
                break;
            }
            let (name, value) = header.split_once(':').unwrap_or((header, ""));
            if name.eq_ignore_ascii_case("content-length") {
                length = value.trim().parse::<usize>().ok();
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                chunked = value.to_ascii_lowercase().contains("chunked");
            }
        }
        let mut body = Vec::new();
        match length {
            Some(n) if !chunked => {
                body.resize(n, 0);
                reader.read_exact(&mut body).map_err(|e| e.to_string())?;
            }
            _ => {
                reader.read_to_end(&mut body).map_err(|e| e.to_string())?;
                if chunked {
                    body = unchunk(&body)?;
                }
            }
        }
        if status.split_whitespace().nth(1) != Some("200") {
            return Err(format!(
                "{target}: {} {}",
                status.trim_end(),
                String::from_utf8_lossy(&body)
            ));
        }
        serde_json::from_slice(&body).map_err(|e| format!("{target}: {e}"))
    }

    fn wait_started(&mut self, seconds: u64) -> bool {
        let deadline = Instant::now() + Duration::from_secs(seconds);
        while Instant::now() < deadline {
            if matches!(self.process.try_wait(), Ok(Some(_))) {
                return false;
            }
            if self
                .api("core/view/version", &[], Duration::from_secs(5))
                .is_ok()
            {
                return true;
            }
            thread::sleep(Duration::from_secs(1));
        }
        false
    }

    /// Crawls the site with the Adaptive Spider and returns its stop reason.
    fn crawl(&self, url: &str, seconds: u64) -> Result<String, String> {
        let minute = Duration::from_secs(60);
        let scan = text(&unwrap(self.api(
            "adaptiveSpider/action/scan",
            &[("url", url), ("maxDuration", "2")],
            minute,
        )?));
        let deadline = Instant::now() + Duration::from_secs(seconds);
        while Instant::now() < deadline {
            let status = text(&unwrap(self.api(
                "adaptiveSpider/view/status",
                &[("scanId", &scan)],
                minute,
            )?));
            if status.parse::<u32>().is_ok_and(|s| s >= 100) {
                let state = unwrap(self.api(
                    "adaptiveSpider/view/scanState",
                    &[("scanId", &scan)],
                    minute,
                )?);
                return completed_crawl(&state);
            }
            thread::sleep(Duration::from_secs(1));
        }
        Err("the crawl did not finish".into())
    }

    fn stop(mut self) {
        let _ = self.api("core/action/shutdown", &[], Duration::from_secs(10));
        let deadline = Instant::now() + Duration::from_secs(60);
        while Instant::now() < deadline {
            if !matches!(self.process.try_wait(), Ok(None)) {
                return;
            }
            thread::sleep(Duration::from_millis(250));
        }
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

// Progress reaches 100 for every terminal state, including errors and time limits.
fn completed_crawl(state: &Value) -> Result<String, String> {
    match state.get("stopReason").and_then(Value::as_str) {
        Some("finished") => Ok("finished".into()),
        Some(reason) => Err(format!("unexpected crawl stop reason: {reason:?}")),
        None => Err("missing or invalid crawl stop reason".into()),
    }
}

#[test]
fn only_normal_completion_passes_the_installation_check() {
    assert_eq!(
        completed_crawl(&json!({"stopReason":"finished"})),
        Ok("finished".into())
    );
    for reason in [
        "error", "time", "requests", "states", "stopped", "", "unknown",
    ] {
        assert!(completed_crawl(&json!({"stopReason":reason})).is_err());
    }
    for invalid in [
        json!({}),
        json!({"stopReason":null}),
        json!({"stopReason":42}),
    ] {
        assert!(completed_crawl(&invalid).is_err());
    }
}

/// The value of a one-member object, as the API wraps its answers.
fn unwrap(value: Value) -> Value {
    match value {
        Value::Object(map) if map.len() == 1 => {
            map.into_iter().next().map(|(_, v)| v).unwrap_or_default()
        }
        other => other,
    }
}

fn text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn java() -> PathBuf {
    let name = if cfg!(windows) { "java.exe" } else { "java" };
    if let Some(home) = std::env::var_os("JAVA_HOME") {
        let java = PathBuf::from(home).join("bin").join(name);
        if java.is_file() {
            return java;
        }
    }
    PathBuf::from(name)
}

/// Renames a folder, retrying while Windows still holds a file of it: a program just stopped can.
fn rename(from: &Path, to: &Path) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        match std::fs::rename(from, to) {
            Ok(()) => return,
            Err(e) if e.kind() != std::io::ErrorKind::NotFound && Instant::now() < deadline => {
                thread::sleep(Duration::from_secs(1));
            }
            Err(e) => panic!("{} to {}: {e}", from.display(), to.display()),
        }
    }
}

/// Renames the tools folder away, and back when dropped.
struct Hidden {
    tools: PathBuf,
    away: PathBuf,
}

impl Hidden {
    fn new(install: &Path) -> Hidden {
        let hidden = Hidden {
            tools: install.join("tools"),
            away: install.join("tools.hidden-by-check"),
        };
        rename(&hidden.tools, &hidden.away);
        hidden
    }
}

impl Drop for Hidden {
    fn drop(&mut self) {
        rename(&self.away, &self.tools);
    }
}

#[derive(Default)]
struct Checks(Vec<Value>);

impl Checks {
    fn add(&mut self, name: &str, passed: bool, detail: Value) -> bool {
        let mut check = json!({"check": name, "passed": passed});
        if !detail.is_null() {
            check["detail"] = detail;
        }
        self.0.push(check);
        passed
    }

    fn passed(&self) -> bool {
        self.0.iter().all(|c| c["passed"] == true)
    }
}

/// One crawl by a fresh daemon: the paths the site was asked for, or why there are none.
fn crawl_once(
    jar: &Path,
    work: &Path,
    label: &str,
    site: &Site,
) -> Result<(Vec<String>, String), String> {
    site.take();
    let log = work.join(format!("zap-{label}.log"));
    let mut zap = Zap::start(jar, &work.join(format!("home-{label}")), &log);
    let result = if zap.wait_started(240) {
        zap.crawl(&site.url(), 180)
    } else {
        Err("WireZap did not start".into())
    };
    zap.stop();
    let stop = result.map_err(|e| format!("{e}; the end of its log:\n{}", tail(&log, 40)))?;
    let paths: BTreeSet<String> = site.take().into_iter().collect();
    Ok((paths.into_iter().collect(), stop))
}

/// The last lines of a file, or why it cannot be read.
fn tail(file: &Path, lines: usize) -> String {
    match std::fs::read(file) {
        Ok(bytes) => {
            let text = String::from_utf8_lossy(&bytes);
            let all: Vec<&str> = text.lines().collect();
            all[all.len().saturating_sub(lines)..].join("\n")
        }
        Err(e) => format!("{}: {e}", file.display()),
    }
}

fn report(requested: &Result<(Vec<String>, String), String>) -> Value {
    match requested {
        Ok((paths, stop)) => json!({"requested": paths, "stop": stop}),
        Err(e) => json!({"requested": null, "error": e}),
    }
}

fn check(
    install: &Path,
    work: &Path,
    checks: &mut Checks,
    out: &mut serde_json::Map<String, Value>,
) {
    let exe = if cfg!(windows) { ".exe" } else { "" };
    let tool = install.join("tools").join(format!("wirezap-js-calls{exe}"));
    let tool_name = format!("tools/wirezap-js-calls{exe}");
    let mut installed: Vec<String> = std::fs::read_dir(install.join("tools"))
        .map(|d| {
            d.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    installed.sort();
    out.insert("installed_tools".into(), json!(installed));
    let mut jars: Vec<PathBuf> = std::fs::read_dir(install)
        .map(|d| d.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    jars.retain(|p| {
        p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("zap-") && n.ends_with(".jar"))
    });
    let names: Vec<String> = jars.iter().map(|p| p.display().to_string()).collect();
    if !checks.add(
        "the installation has WireZap's jar at its root",
        jars.len() == 1,
        json!(names),
    ) {
        return;
    }
    let jar = &jars[0];
    if !checks.add(
        &format!("the installation has {tool_name}"),
        tool.is_file(),
        Value::Null,
    ) {
        return;
    }
    if cfg!(windows) {
        checks.add(
            "the installation has ZAP.exe",
            install.join("ZAP.exe").is_file(),
            Value::Null,
        );
    }
    let version = Command::new(&tool).arg("--version").output();
    let (ran, said) = match &version {
        Ok(o) => (
            o.status.success() && o.stdout.starts_with(b"wirezap-js-calls "),
            String::from_utf8_lossy(if o.stdout.is_empty() {
                &o.stderr
            } else {
                &o.stdout
            })
            .trim()
            .to_string(),
        ),
        Err(e) => (false, e.to_string()),
    };
    checks.add("the installed program runs", ran, json!(said));

    let site = Site::start();
    let with = crawl_once(jar, work, "installed", &site);
    out.insert("installed".into(), report(&with));
    if checks.add(
        "the installed WireZap crawls the site",
        with.is_ok(),
        report(&with),
    ) && let Ok((paths, _)) = &with
    {
        checks.add(
            &format!("with {tool_name} the crawl requests {HIDDEN}, which only a script builds"),
            paths.iter().any(|p| p == HIDDEN),
            json!(paths),
        );
    }
    let without = {
        let _hidden = Hidden::new(install);
        crawl_once(jar, work, "without-tools", &site)
    };
    out.insert("without_tools".into(), report(&without));
    if checks.add(
        "without the tools folder WireZap crawls the site",
        without.is_ok(),
        report(&without),
    ) && let Ok((paths, _)) = &without
    {
        checks.add(
            &format!("without it the crawl does not request {HIDDEN}"),
            !paths.iter().any(|p| p == HIDDEN),
            json!(paths),
        );
        checks.add(
            "without it the crawl still reads the page and the script",
            ["/", "/static/console.js"]
                .iter()
                .all(|w| paths.iter().any(|p| p == w)),
            json!(paths),
        );
    }
    checks.add(
        "the tools folder is back in place",
        tool.is_file(),
        Value::Null,
    );
}

#[test]
fn the_installed_spider_uses_the_installed_program() {
    let Some(install) = std::env::var_os("WIREZAP_INSTALLED").filter(|v| !v.is_empty()) else {
        eprintln!("WIREZAP_INSTALLED is not set: no installation checked");
        return;
    };
    // Absolute but not canonical: on Windows a canonical path starts with \\?\, which Java reads as
    // the name of a network share.
    let install = std::path::absolute(PathBuf::from(&install))
        .unwrap_or_else(|e| panic!("{}: {e}", PathBuf::from(&install).display()));
    assert!(install.is_dir(), "{} is not a folder", install.display());
    let work = std::env::var_os("WIREZAP_INSTALLED_WORK")
        .filter(|v| !v.is_empty())
        .map_or_else(
            || std::env::temp_dir().join(format!("wirezap-installed-{}", std::process::id())),
            PathBuf::from,
        );
    std::fs::create_dir_all(&work).unwrap_or_else(|e| panic!("{}: {e}", work.display()));

    let mut checks = Checks::default();
    let mut out = serde_json::Map::new();
    out.insert("install".into(), json!(install.display().to_string()));
    check(&install, &work, &mut checks, &mut out);
    let passed = checks.passed();
    out.insert("checks".into(), Value::Array(checks.0));
    out.insert("passed".into(), json!(passed));
    let text = serde_json::to_string_pretty(&Value::Object(out)).expect("the report");
    println!("{text}");
    let file = work.join("installed.json");
    std::fs::write(&file, &text).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
    assert!(
        passed,
        "the installed WireZap failed a check: see {}",
        file.display()
    );
    println!("checked {}", install.display());
}

#[test]
fn request_targets_give_their_path() {
    assert_eq!(path_of("/svc/catalog.json?x=1"), "/svc/catalog.json");
    assert_eq!(path_of("http://127.0.0.1:8080/about#top"), "/about");
    assert_eq!(path_of("http://127.0.0.1:8080"), "/");
    assert_eq!(encode("http://a/b c"), "http%3A%2F%2Fa%2Fb%20c");
    assert_eq!(
        unchunk(b"4\r\n{\"a\"\r\n3\r\n:1}\r\n0\r\n\r\n").unwrap(),
        b"{\"a\":1}"
    );
    let site = Site::start();
    for path in ["/", "/static/console.js", "/nowhere"] {
        let mut stream = TcpStream::connect(site.address).unwrap();
        write!(stream, "GET {path}?q=1 HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        let ok = path != "/nowhere";
        assert_eq!(answer.starts_with("HTTP/1.1 200 "), ok, "{answer}");
        if path == "/static/console.js" {
            assert!(answer.ends_with(SCRIPT));
        }
    }
    assert_eq!(site.take(), ["/", "/static/console.js", "/nowhere"]);
}
