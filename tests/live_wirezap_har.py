"""Verify the WireZap HAR CLI using a packaged daemon and a local HTTP fixture."""

import argparse
from contextlib import contextmanager
import hashlib
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import stat
from pathlib import Path
import runpy
import secrets
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.parse import urlencode

REPO = Path(__file__).resolve().parents[1]
SMOKE = runpy.run_path(str(REPO / ".github/scripts/verify-linux-install.py"))
PRIVATE_COOKIE = "wirezap-private-cookie-live-fixture"
TEXT = "expected live fixture café".encode()
BINARY = b"\xab\x00\x82wirezap"


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        status, body, media = 200, TEXT, "text/plain; charset=utf-8"
        if self.path == "/binary":
            body, media = BINARY, "application/octet-stream"
        elif self.path.startswith("/gate?"):
            body = b"plausible sign-in page"
        elif self.path == "/redirect":
            status = 302
        elif self.path == "/offline":
            status = 503
        elif self.path == "/partial":
            status = 206
        self.send_response(status)
        if status == 302:
            self.send_header("Location", "/start")
        if status == 206:
            self.send_header("Content-Range", f"bytes 0-{len(body) - 1}/{len(body) + 1}")
        self.send_header("Content-Type", media)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@contextmanager
def fixture():
    with ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as server:
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join(timeout=5)
            assert not thread.is_alive()


def get(port, target, headers):
    conn = HTTPConnection("127.0.0.1", port, timeout=8)
    try:
        conn.request("GET", target, headers=headers)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def assessment_record(base, har, run_id):
    routes = [
        ("start", "/start", TEXT), ("binary", "/binary", BINARY),
        ("gate", "/gate?private=query-canary", TEXT), ("redirect", "/redirect", TEXT),
        ("offline", "/offline", TEXT), ("partial", "/partial", TEXT),
        ("query", "/query?version=expected", TEXT),
    ]
    identity = {"project_id": "live-private-project", "run_id": run_id}
    return {
        **identity, "schema_version": 1, "findings": [],
        "coverage": {
            **identity, "browser_ready": False, "extension_ready": False,
            "authentication_required": False, "stop_reason": "exhausted",
            "expected_routes": [route for route, _, _ in routes],
        },
        "har": {
            "sha256": hashlib.sha256(har).hexdigest(),
            "routes": [
                {"route_id": route, "url": base + path, "method": "GET",
                 "body_sha256": hashlib.sha256(body).hexdigest()}
                for route, path, body in routes
            ],
        },
    }


def run_report(work, base, har):
    assessment = assessment_record(base, har, "live-private-run")
    assert PRIVATE_COOKIE.encode() in har
    record = work / "assessment.json"
    record.write_text(json.dumps(assessment), encoding="utf-8")
    capture = work / "fixture.har"
    capture.write_bytes(har)
    diagnostics = work / "diagnostics.json"
    command = [
        sys.executable, "-m", "tools.wirezap", str(record), "--har",
        str(capture), "--route-diagnostics", str(diagnostics),
    ]
    result = subprocess.run(command, cwd=REPO, capture_output=True, timeout=10)
    assert result.returncode == 3 and result.stderr == b"", (result.returncode, result.stderr)
    report = json.loads(result.stdout)
    assert report["coverage"] == {"status": "incomplete", "expected": 7, "reached": 2}, report
    assert report["findings"] == []
    for private in (PRIVATE_COOKIE, "query-canary", base, "live-private", assessment["har"]["sha256"]):
        assert private.encode() not in result.stdout
    diagnostic_bytes = diagnostics.read_bytes()
    private = json.loads(diagnostic_bytes)
    assert private["assessment_id"] == report["assessment_id"]
    assert private["coverage"] == {
        **report["coverage"], "reasons": [
            "browser_not_ready", "extension_not_ready", "routes_not_reached",
        ],
    }
    expected_routes = [
        ("start", "verified", 2, []),
        ("binary", "verified", 1, []),
        ("gate", "response_not_verified", 1, ["body_digest_mismatch"]),
        ("redirect", "response_not_verified", 1, ["status_unsuccessful"]),
        ("offline", "response_not_verified", 1, ["status_unsuccessful"]),
        ("partial", "response_not_verified", 1, ["status_partial"]),
        ("query", "request_not_seen", 0, []),
    ]
    assert private["routes"] == [
        {"route_id": route, "status": status, "observations": count, "reasons": reasons}
        for route, status, count, reasons in expected_routes
    ]
    assert stat.S_IMODE(diagnostics.stat().st_mode) == 0o600
    for private_value in (PRIVATE_COOKIE, "query-canary", base, "plausible sign-in page"):
        assert private_value.encode() not in diagnostic_bytes
    repeat = subprocess.run(command, cwd=REPO, capture_output=True, timeout=10)
    assert (repeat.returncode, repeat.stdout, repeat.stderr) == (
        1, b"", b"Could not write private route diagnostics.\n"
    )
    assert diagnostics.read_bytes() == diagnostic_bytes
    diagnostics.unlink()
    capture.write_bytes(har + b"\n")
    tampered = subprocess.run(command, cwd=REPO, capture_output=True, timeout=10)
    assert (tampered.returncode, tampered.stdout, tampered.stderr) == (
        1, b"", b"Invalid WireZap assessment record.\n"
    )
    assert not diagnostics.exists()


def run_comparison(work, base, before, after):
    command = [sys.executable, "-m", "tools.wirezap.compare"]
    for name, har in (("before", before), ("after", after)):
        record = work / f"{name}.json"
        record.write_text(json.dumps(assessment_record(base, har, f"live-private-{name}")), encoding="utf-8")
        command.append(str(record))
    for name, har in (("before", before), ("after", after)):
        capture = work / f"{name}.har"
        capture.write_bytes(har)
        command.extend((f"--{name}-har", str(capture)))

    result = subprocess.run(command, cwd=REPO, capture_output=True, timeout=10)
    assert result.returncode == 3 and result.stderr == b"", (result.returncode, result.stderr)
    report = json.loads(result.stdout)
    assert report["before"]["coverage"] == {"status": "incomplete", "expected": 7, "reached": 2}
    assert report["after"]["coverage"] == {"status": "incomplete", "expected": 7, "reached": 1}
    assert report["comparison_limits"] == ["before_coverage_incomplete", "after_coverage_incomplete"]
    assert report["before"]["assessment_id"] != report["after"]["assessment_id"]
    assert report["findings"] == []
    for private_value in (PRIVATE_COOKIE, "query-canary", base, "live-private"):
        assert private_value.encode() not in result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="local WireZap Linux tar.gz")
    parser.add_argument("--sha256", required=True, help="verified archive SHA-256")
    args = parser.parse_args()
    with args.archive.open("rb") as archive:
        if hashlib.file_digest(archive, "sha256").hexdigest() != args.sha256.lower():
            raise SystemExit("The archive SHA-256 differs from the expected value.")
    with TemporaryDirectory(prefix="wirezap-live-har-") as temp:
        work = Path(temp)
        SMOKE["extract"](args.archive, work / "install")
        launcher, = (work / "install").glob("*/zap.sh")
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            zap_port = reservation.getsockname()[1]
        key = secrets.token_hex(32)
        with (work / "startup.log").open("wb") as log, fixture() as base:
            process = subprocess.Popen(
                [str(launcher), "-daemon", "-silent", "-dir", str(work / "profile"),
                 "-host", "127.0.0.1", "-port", str(zap_port),
                 "-config", f"api.key={key}", "-config", "start.checkForUpdates=false"],
                stdout=log, stderr=subprocess.STDOUT,
            )
            try:
                installed = SMOKE["installed_inventory"](zap_port, key, process)
                expected = {path.name for path in (launcher.parent / "plugin").glob("*.zap")}
                actual = {
                    Path(item["file"]).name for item in installed
                    if item["installationStatus"] == "INSTALLED"
                }
                assert expected and actual == expected and len(installed) == len(expected)
                for path, status in (
                    ("/start", 200), ("/start", 200), ("/binary", 200),
                    ("/gate?private=query-canary", 200), ("/redirect", 302),
                    ("/offline", 503), ("/partial", 206), ("/query?version=different", 200),
                ):
                    assert get(zap_port, base + path, {"Cookie": f"key={PRIVATE_COOKIE}"})[0] == status
                endpoint = "/OTHER/core/other/messagesHar/?" + urlencode({"baseurl": base + "/"})
                status, har = get(zap_port, endpoint, {"X-ZAP-API-Key": key})
                assert status == 200, status
                log_data = json.loads(har)["log"]
                assert log_data["version"] == "1.2" and len(log_data["entries"]) == 8
                run_report(work, base, har)
                assert SMOKE["request"](zap_port, key, "core/action/newSession")["Result"] == "OK"
                assert get(zap_port, base + "/start", {"Cookie": f"key={PRIVATE_COOKIE}"})[0] == 200
                status, follow_up = get(zap_port, endpoint, {"X-ZAP-API-Key": key})
                assert status == 200 and len(json.loads(follow_up)["log"]["entries"]) == 1
                run_comparison(work, base, har, follow_up)
                shutdown = SMOKE["request"](zap_port, key, "core/action/shutdown")
                assert shutdown.get("Result") == "OK" and process.wait(timeout=15) == 0
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
    print(
        f"Live fixture passed with {len(actual)} installed add-ons and 8 plus 1 exported requests. "
        "Comparison kept the 2-of-7 and 1-of-7 runs incomplete. Verified redaction, "
        "stale digest rejection, and clean shutdown."
    )


if __name__ == "__main__":
    main()
