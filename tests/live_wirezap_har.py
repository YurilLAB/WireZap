"""Verify the WireZap HAR CLI using a packaged daemon and a local HTTP fixture."""

import argparse
import base64
from collections import Counter
from contextlib import contextmanager
import hashlib
from http.client import HTTPConnection, IncompleteRead
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import stat
from pathlib import Path
import runpy
import secrets
import shutil
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.parse import urlencode
from zipfile import ZipFile

REPO = Path(__file__).resolve().parents[1]
SMOKE = runpy.run_path(str(REPO / ".github/scripts/verify-linux-install.py"))
NATIVE_AJAX_FILE = "spiderAjax-release-23.33.0.zap"
NATIVE_AJAX_SHA256 = "38ce8c3d68fe460a17762af40d22cd43f5dc6a5cab5d7538801c8057e30198c6"
PRIVATE_COOKIE = "wirezap-private-cookie-live-fixture"
TEXT = "expected live fixture café".encode()
BINARY = b"\xab\x00\x82wirezap"
CREATED = b'{"id":1}'
ROUTES = [
    ("start", "GET", "/start", TEXT), ("binary", "GET", "/binary", BINARY),
    ("gate", "GET", "/gate?private=query-canary", TEXT),
    ("redirect", "GET", "/redirect", TEXT), ("offline", "GET", "/offline", TEXT),
    ("partial", "GET", "/partial", TEXT), ("query", "GET", "/query?version=expected", TEXT),
    ("head", "HEAD", "/head", b""), ("no-content", "GET", "/no-content", b""),
    ("reset-content", "GET", "/reset-content", b""), ("empty-200", "GET", "/empty-200", b""),
    ("created", "POST", "/created", CREATED),
    ("accepted", "GET", "/accepted", TEXT),
    ("untyped", "GET", "/untyped", BINARY), ("blank-type", "GET", "/blank-type", BINARY),
    ("short-text", "GET", "/short-text", TEXT),
]
REQUESTS = [
    ("GET", "/start", 200), ("GET", "/start", 200), ("GET", "/binary", 200),
    ("GET", "/gate?private=query-canary", 200), ("GET", "/redirect", 302),
    ("GET", "/offline", 503), ("GET", "/partial", 206), ("GET", "/query?version=different", 200),
    ("HEAD", "/head", 200), ("GET", "/no-content", 204), ("GET", "/reset-content", 205),
    ("GET", "/empty-200", 200), ("POST", "/created", 201),
    ("GET", "/accepted", 202), ("GET", "/untyped", 200), ("GET", "/blank-type", 200),
    ("GET", "/short-text", 200),
]
UNTYPED_PATHS = ("/head", "/no-content", "/reset-content", "/empty-200")


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_HEAD(self):
        self.send_response(200 if self.path == "/head" else 404)
        # HEAD may describe the size of the corresponding GET representation.
        self.send_header("Content-Length", str(len(TEXT)))
        self.end_headers()

    def do_POST(self):
        if self.path != "/created":
            self.send_error(404)
            return
        self.send_response(201)
        self.send_header("Location", "/items/1")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(CREATED)))
        self.end_headers()
        self.wfile.write(CREATED)

    def do_GET(self):
        status, body, media = 200, TEXT, "text/plain; charset=utf-8"
        if self.path == "/binary":
            body, media = BINARY, "application/octet-stream"
        elif self.path in ("/untyped", "/blank-type"):
            body = BINARY
            media = None if self.path == "/untyped" else ""
        elif self.path == "/accepted":
            status = 202
        elif self.path == "/gate?private=query-canary":
            body = b"plausible sign-in page"
        elif self.path == "/redirect":
            status = 302
        elif self.path == "/offline":
            status = 503
        elif self.path == "/partial":
            status = 206
        elif self.path in ("/no-content", "/reset-content", "/empty-200"):
            status = {"/no-content": 204, "/reset-content": 205, "/empty-200": 200}[self.path]
            self.send_response(status)
            if status != 204:
                self.send_header("Content-Length", "0")
            self.end_headers()
            return
        elif self.path not in ("/start", "/query?version=different", "/short-text"):
            status, body = 404, b"unknown fixture route"
        self.send_response(status)
        if status == 302:
            self.send_header("Location", "/start")
        if status == 202:
            self.send_header("Location", "/job-status")
        if status == 206:
            self.send_header("Content-Range", f"bytes 0-{len(body) - 1}/{len(body) + 1}")
        if media is not None:
            self.send_header("Content-Type", media)
        self.send_header("Content-Length", str(len(body) + (37 if self.path == "/short-text" else 0)))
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


def request(port, method, target, headers):
    conn = HTTPConnection("127.0.0.1", port, timeout=8)
    try:
        conn.request(method, target, headers=headers)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def capture_session(port, base, key, requests, marker):
    headers = {"Cookie": f"key={PRIVATE_COOKIE}", "X-WireZap-Fixture-Run": marker}
    for method, path, status in requests:
        if path == "/short-text":
            try:
                request(port, method, base + path, headers)
            except IncompleteRead as error:
                assert error.partial == TEXT and error.expected == 37
                continue
            raise AssertionError("Expected a short transfer through the packaged proxy")
        observed_status, _ = request(port, method, base + path, headers)
        assert observed_status == status, (method, path, observed_status)
    endpoint = "/OTHER/core/other/messagesHar/?" + urlencode({"baseurl": base + "/"})
    status, har = request(port, "GET", endpoint, {"X-ZAP-API-Key": key})
    assert status == 200, status
    log = json.loads(har)["log"]
    assert log["version"] == "1.2"
    observed = Counter()
    untyped_urls = {base + path for path in UNTYPED_PATHS}
    for entry in log["entries"]:
        recorded = entry["request"]
        response = entry["response"]
        observed[(recorded["method"], recorded["url"], response["status"])] += 1
        markers = [
            h["value"] for h in recorded["headers"] if h["name"].lower() == "x-wirezap-fixture-run"
        ]
        assert markers == [marker], "HAR contains a request from a different fixture session"
        if recorded["url"] == base + "/created":
            locations = [h["value"] for h in response["headers"] if h["name"].lower() == "location"]
            assert locations == [response["redirectURL"]] == ["/items/1"]
        if recorded["url"] in (base + "/untyped", base + "/blank-type"):
            content = response["content"]
            assert content["mimeType"] == "" and content["encoding"] == "base64"
            assert content["size"] == response["bodySize"] == len(BINARY)
            assert base64.b64decode(content["text"], validate=True) == BINARY
        if recorded["url"] in untyped_urls:
            content = response["content"]
            assert response["bodySize"] == content["size"] == 0
            assert content["mimeType"] == "" and "text" not in content and "encoding" not in content
            if recorded["method"] == "HEAD":
                lengths = [
                    h["value"] for h in response["headers"] if h["name"].lower() == "content-length"
                ]
                assert lengths == [str(len(TEXT))]
    assert observed == Counter((method, base + path, status) for method, path, status in requests)
    return har


def assessment_record(base, har, run_id):
    identity = {"project_id": "live-private-project", "run_id": run_id}
    return {
        **identity, "schema_version": 1,
        "metadata": {"author": "private-analyst-canary", "source": "/private/capture-origin"},
        # These synthetic findings have no verification evidence. A good HAR visit
        # must never upgrade their verdict in a recipient's report or issue draft.
        "findings": [
            {**identity, "target_id": "private-service", "route_id": "start", "method": "GET",
             "input_id": slot, "severity": "low", "rule_id": 10021}
            for slot in ("private-slot-one", "private-slot-two")
        ],
        "coverage": {
            **identity, "browser_ready": False, "extension_ready": False,
            "authentication_required": False, "stop_reason": "exhausted",
            "expected_routes": [route for route, _, _, _ in ROUTES],
        },
        "har": {
            "sha256": hashlib.sha256(har).hexdigest(),
            "routes": [
                {"route_id": route, "url": base + path, "method": method,
                 "body_sha256": hashlib.sha256(body).hexdigest()}
                for route, method, path, body in ROUTES
            ],
        },
    }


def share_payload(work, command, kind, member_name, private_values):
    directory = work / f"recipient-{kind}"
    directory.mkdir()
    result = subprocess.run(
        [*command, "--share-to", str(directory)], cwd=REPO, capture_output=True, timeout=10
    )
    assert (result.returncode, result.stdout, result.stderr) == (3, b"", b""), result.stderr
    path = directory / f"wirezap-{kind}.zip"
    assert list(directory.iterdir()) == [path]
    with ZipFile(path) as archive:
        assert archive.namelist() == [member_name] and not archive.comment
        member = archive.getinfo(member_name)
        assert member.date_time == (1980, 1, 1, 0, 0, 0) and not member.comment and not member.extra
        payload = archive.read(member)
    raw = path.read_bytes()
    for value in (
        *private_values, PRIVATE_COOKIE, "query-canary", "live-private", "private-analyst-canary",
        "/private/capture-origin", "private-slot-", "private-service", "private-before-marker",
        "private-after-marker", str(work), "fixture.har", "before.har", "after.har", "wz1-", "wza1-",
    ):
        assert value.encode() not in raw and value.encode() not in payload
    return payload


def run_report(work, base, har):
    assessment = assessment_record(base, har, "live-private-run")
    assert PRIVATE_COOKIE.encode() in har
    record = work / "assessment.json"
    record.write_text(json.dumps(assessment), encoding="utf-8")
    capture = work / "fixture.har"
    capture.write_bytes(har)
    diagnostics = work / "diagnostics.json"
    command = [sys.executable, "-m", "tools.wirezap", str(record), "--har", str(capture)]
    diagnostic_command = [*command, "--route-diagnostics", str(diagnostics)]
    result = subprocess.run(diagnostic_command, cwd=REPO, capture_output=True, timeout=10)
    assert result.returncode == 3 and result.stderr == b"", (result.returncode, result.stderr)
    report = json.loads(result.stdout)
    assert report["coverage"] == {"status": "incomplete", "expected": len(ROUTES), "reached": 9}, report
    finding_ids = [row["finding_id"] for row in report["findings"]]
    assert len(set(finding_ids)) == 2
    assert all(row["verification"] == "inconclusive" for row in report["findings"])
    secrets_in_record = [
        base, assessment["har"]["sha256"], report["assessment_id"], *finding_ids,
        json.loads(har)["log"]["entries"][0]["startedDateTime"],
    ]
    shared = json.loads(share_payload(work, command, "assessment", "report.json", secrets_in_record))
    assert shared["coverage"] == report["coverage"]
    assert shared["findings"] == [
        {"rule_id": 10021, "severity": "low", "verification": "inconclusive", "count": 2}
    ]
    draft_command = [
        sys.executable, "-m", "tools.wirezap.draft", str(record), "--har", str(capture),
        "--finding", finding_ids[0],
    ]
    draft = share_payload(work, draft_command, "finding", "finding.txt", secrets_in_record).decode()
    assert "10021" in draft and "inconclusive" in draft and "9/16" in draft
    assert all(ref.removeprefix("wz1-")[:12] not in draft for ref in finding_ids)
    for private in (
        PRIVATE_COOKIE, "query-canary", base, "live-private", "private-before-marker",
        assessment["har"]["sha256"],
    ):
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
        ("head", "verified", 1, []),
        ("no-content", "verified", 1, []),
        ("reset-content", "verified", 1, []),
        ("empty-200", "response_not_verified", 1, ["body_missing"]),
        ("created", "verified", 1, []),
        ("accepted", "verified", 1, []),
        ("untyped", "verified", 1, []), ("blank-type", "verified", 1, []),
        ("short-text", "response_not_verified", 1, ["body_inconsistent"]),
    ]
    assert private["routes"] == [
        {"route_id": route, "status": status, "observations": count, "reasons": reasons}
        for route, status, count, reasons in expected_routes
    ]
    assert stat.S_IMODE(diagnostics.stat().st_mode) == 0o600
    for private_value in (PRIVATE_COOKIE, "query-canary", base, "plausible sign-in page", "private-before-marker"):
        assert private_value.encode() not in diagnostic_bytes
    repeat = subprocess.run(diagnostic_command, cwd=REPO, capture_output=True, timeout=10)
    assert (repeat.returncode, repeat.stdout, repeat.stderr) == (
        1, b"", b"Could not write private route diagnostics.\n"
    )
    assert diagnostics.read_bytes() == diagnostic_bytes
    diagnostics.unlink()
    # Re-evaluate the exact same recorded 201 and body under two private proofs.
    assessment["schema_version"] = 2
    created_rule = next(rule for rule in assessment["har"]["routes"] if rule["route_id"] == "created")
    for expected_status, reached in ((201, 9), (200, 8)):
        created_rule["expected_status"] = expected_status
        record.write_text(json.dumps(assessment), encoding="utf-8")
        checked = subprocess.run(diagnostic_command, cwd=REPO, capture_output=True, timeout=10)
        assert checked.returncode == 3 and not checked.stderr
        checked_report = json.loads(checked.stdout)
        assert checked_report == {**report, "coverage": {**report["coverage"], "reached": reached}}
        rows = json.loads(diagnostics.read_bytes())["routes"]
        row = next(item for item in rows if item["route_id"] == "created")
        assert row["reasons"] == ([] if expected_status == 201 else ["status_mismatch"])
        diagnostics.unlink()
    capture.write_bytes(har + b"\n")
    tampered = subprocess.run(diagnostic_command, cwd=REPO, capture_output=True, timeout=10)
    assert (tampered.returncode, tampered.stdout, tampered.stderr) == (
        1, b"", b"Invalid WireZap assessment record.\n"
    )
    assert not diagnostics.exists()
    directory = work / "invalid-share"
    directory.mkdir()
    invalid = subprocess.run(
        [*command, "--share-to", str(directory)], cwd=REPO, capture_output=True, timeout=10
    )
    assert invalid.returncode == 1 and not invalid.stdout and not list(directory.iterdir())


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
    assert report["before"]["coverage"] == {"status": "incomplete", "expected": len(ROUTES), "reached": 9}
    assert report["after"]["coverage"] == {"status": "incomplete", "expected": len(ROUTES), "reached": 1}
    assert report["comparison_limits"] == [
        "before_coverage_incomplete", "after_coverage_incomplete",
        "before_findings_inconclusive", "after_findings_inconclusive",
    ]
    assert report["before"]["assessment_id"] != report["after"]["assessment_id"]
    assert len(report["findings"]) == 2
    shared = json.loads(share_payload(work, command, "comparison", "report.json", [
        base, hashlib.sha256(before).hexdigest(), hashlib.sha256(after).hexdigest(),
        report["before"]["assessment_id"], report["after"]["assessment_id"],
        *(row["finding_id"] for row in report["findings"]),
    ]))
    assert shared["before"] == report["before"]["coverage"]
    assert shared["after"] == report["after"]["coverage"]
    assert sorted(shared["comparison_limits"]) == sorted(report["comparison_limits"])
    inconclusive = {"severity": "low", "verification": "inconclusive"}
    assert shared["findings"] == [
        {"rule_id": 10021, "before": inconclusive, "after": inconclusive, "count": 2}
    ]
    for private_value in (PRIVATE_COOKIE, "query-canary", base, "live-private", "private-before-marker", "private-after-marker"):
        assert private_value.encode() not in result.stdout


def main():
    if not __debug__:
        raise SystemExit("The live fixture requires Python assertions.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="local WireZap Linux tar.gz")
    parser.add_argument("--sha256", required=True, help="verified archive SHA-256")
    parser.add_argument("--spider-firefox", type=Path,
                        help="also check both packaged spiders on the isolated five-page fixture")
    parser.add_argument("--native-ajax-addon", type=Path,
                        help="also check the pinned optional AJAX add-on in the extracted test copy")
    parser.add_argument("--site-pair-output", type=Path,
                        help="also benchmark all three engines on the good and bad sites and save a new JSON score")
    parser.add_argument("--reading-output", type=Path,
                        help="also compare independent and shared reading indexes and save a new JSON score")
    args = parser.parse_args()
    if args.native_ajax_addon is not None and args.spider_firefox is None:
        parser.error("--native-ajax-addon requires --spider-firefox")
    if args.site_pair_output is not None and args.native_ajax_addon is None:
        parser.error("--site-pair-output requires --native-ajax-addon")
    if args.reading_output is not None and args.native_ajax_addon is None:
        parser.error("--reading-output requires --native-ajax-addon")
    with args.archive.open("rb") as archive:
        if hashlib.file_digest(archive, "sha256").hexdigest() != args.sha256.lower():
            raise SystemExit("The archive SHA-256 differs from the expected value.")
    with TemporaryDirectory(prefix="wirezap-live-har-") as temp:
        work = Path(temp)
        SMOKE["extract"](args.archive, work / "install")
        launcher, = (work / "install").glob("*/zap.sh")
        key = secrets.token_hex(32)
        with (work / "startup.log").open("wb") as log, fixture() as base:
            with socket.socket() as reservation:
                reservation.bind(("127.0.0.1", 0))
                zap_port = reservation.getsockname()[1]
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
                har = capture_session(zap_port, base, key, REQUESTS, "private-before-marker")
                run_report(work, base, har)
                assert SMOKE["request"](zap_port, key, "core/action/newSession")["Result"] == "OK"
                follow_up = capture_session(zap_port, base, key, [REQUESTS[0]], "private-after-marker")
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
        if args.spider_firefox is not None:
            command = [sys.executable, str(REPO / "tests/live_wirezap_spider_discovery.py"),
                       str(launcher.parent), str(args.spider_firefox)]
            if args.native_ajax_addon is not None:
                # Hash the very bytes staged in the temporary install. The distribution archive stays intact.
                with args.native_ajax_addon.open("rb") as stream:
                    addon = stream.read(8 * 1024 * 1024 + 1)
                if hashlib.sha256(addon).hexdigest() != NATIVE_AJAX_SHA256:
                    raise SystemExit("The optional native AJAX fixture add-on differs from its release digest.")
                native = work / "native-install"
                shutil.copytree(launcher.parent, native)
                with (native / "plugin" / NATIVE_AJAX_FILE).open("xb") as destination:
                    destination.write(addon)
                if args.reading_output is not None:
                    subprocess.run([
                        sys.executable, str(REPO / "tests/benchmark_wirezap_reading.py"), "measure",
                        str(launcher.parent), str(native), str(args.spider_firefox), str(args.reading_output),
                    ], check=True)
                if args.site_pair_output is not None:
                    subprocess.run([
                        sys.executable, str(REPO / "tests/benchmark_wirezap_site_pair.py"),
                        str(launcher.parent), str(native), str(args.spider_firefox), str(args.site_pair_output),
                    ], check=True)
            for extra in ((), ("--removed-link",), ("--client-alias",)):
                subprocess.run([*command, "--field-guide", *extra], check=True)
            if args.native_ajax_addon is not None:
                subprocess.run([*command[:2], str(native), str(args.spider_firefox), "--native-ajax", "--field-guide"], check=True)
    print(
        f"Live fixture passed with {len(actual)} installed add-ons and {len(REQUESTS)} plus 1 exported requests. "
        "Comparison kept the 9-of-16 and 1-of-16 runs incomplete. Verified the recipient "
        "assessment, comparison and finding archives, stale digest rejection, and clean shutdown."
    )


if __name__ == "__main__":
    main()
