"""Verify the standalone launcher with a real Docker daemon and a synthetic context."""

from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import time

from zapv2 import ZAPv2

import zap_common


def docker(*args, timeout=60):
    result = subprocess.run(
        ["docker", *args], capture_output=True, timeout=timeout, check=False
    )
    if result.returncode:
        raise RuntimeError(f"Docker {args[0]} failed with status {result.returncode}")
    return result.stdout


def control_client(port, key):
    proxy = f"http://127.0.0.1:{port}"
    return ZAPv2(apikey=key, proxies={"http": proxy, "https": proxy})


def verify_authentication(port, key, incorrect_key=None):
    client = control_client(port, key)
    deadline = time.monotonic() + 120
    while True:
        try:
            version = client.core.version
        except (OSError, ValueError):
            if time.monotonic() >= deadline:
                raise RuntimeError("The authenticated control API did not become ready") from None
            time.sleep(0.5)
            continue
        release = r"(?:[0-9]+(?:\.[0-9]+)+(?:-[\w.-]+)?|D-[0-9]{4}-[0-9]{2}-[0-9]{2})"
        if not isinstance(version, str) or not re.fullmatch(release, version):
            raise RuntimeError("The authenticated control API did not return a version")
        break

    if not isinstance(client.core.urls(), list):
        raise RuntimeError("The authenticated URL-list view did not return a list")
    for invalid_key in (None, incorrect_key or secrets.token_hex(32)):
        try:
            result = control_client(port, invalid_key).core.urls()
        except (OSError, ValueError):
            # The default API silently closes requests with missing or incorrect credentials.
            continue
        if result != "bad_api_key":
            raise RuntimeError("The protected URL-list view accepted invalid credentials")
    if client.core.version != version:
        raise RuntimeError("The authenticated version view became unavailable")
    return client


def verify_container(cid, port, key, staged, sibling, context_digest):
    info = json.loads(docker("inspect", cid))[0]
    if info["Config"]["Image"] != zap_common.STANDALONE_ZAP_IMAGE:
        raise RuntimeError("The container is not using the pinned standalone image")
    bindings = info["HostConfig"]["PortBindings"]
    if bindings != {f"{port}/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(port)}]}:
        raise RuntimeError("The control API was not published exclusively on IPv4 loopback")
    if key in json.dumps(info["Config"]):
        raise RuntimeError("The API key appeared in container command or environment metadata")

    target = zap_common.STANDALONE_CONTEXT_PATH
    binds = [m for m in info["Mounts"] if m["Type"] == "bind"]
    selected = [m for m in binds if m["Destination"] == target]
    if (
        len(selected) != 1
        or selected[0]["RW"]
        or Path(selected[0]["Source"]).resolve() != Path(staged).resolve()
    ):
        raise RuntimeError("The selected context was not mounted as a single read-only file")
    if any(sibling.is_relative_to(Path(m["Source"]).resolve()) for m in binds):
        raise RuntimeError("A bind mount exposed a sibling of the selected context")
    docker(
        "exec", "-u", "zap", cid, "test", "!", "-e", str(Path(target).with_name(sibling.name))
    )
    actual = docker("exec", "-u", "zap", cid, "sha256sum", target).split()[0]
    if actual != context_digest:
        raise RuntimeError("The container could not read the selected context bytes")


def main():
    official_digest = r"ghcr\.io/zaproxy/zaproxy@sha256:[0-9a-f]{64}"
    if not re.fullmatch(official_digest, zap_common.STANDALONE_ZAP_IMAGE):
        raise RuntimeError("Expected a digest-pinned official image")
    with tempfile.TemporaryDirectory(prefix="wirezap-control-smoke-") as tmp:
        context = Path(tmp, "smoke.context")
        context.write_text("<configuration><context><name>smoke</name></context></configuration>")
        context_digest = hashlib.sha256(context.read_bytes()).hexdigest().encode()
        sibling = Path(tmp, "private-sibling.txt")
        sibling.write_text("synthetic control")
        with (
            ExitStack() as resources,
            zap_common.packaged_job_deadline(300),
            zap_common.staged_docker_context(context) as staged,
            zap_common.packaged_api_session(resources) as key,
        ):
            port = zap_common.get_free_port()
            incorrect_key = secrets.token_hex(32)
            credentials = (key.encode(), incorrect_key.encode())
            profile = "/tmp/wirezap-control-smoke"
            try:
                cid = zap_common.start_docker_zap(
                    zap_common.STANDALONE_ZAP_IMAGE, port, ["-silent", "-dir", profile], staged
                )
            except subprocess.SubprocessError:
                raise RuntimeError("The standalone image could not be pulled or started") from None
            verify_container(cid, port, key, staged, sibling, context_digest)
            client = verify_authentication(port, key, incorrect_key)
            app_log = docker("exec", "-u", "zap", cid, "cat", profile + "/zap.log")
            if any(token in app_log for token in credentials):
                raise RuntimeError("A synthetic credential appeared in the application log")
            if client.core.shutdown() != "OK" or docker("wait", cid).strip() != b"0":
                raise RuntimeError("The authenticated shutdown did not exit cleanly")
            # Docker sends container stderr and stdout to separate streams.
            logs = subprocess.run(["docker", "logs", cid], capture_output=True, timeout=30)
            if logs.returncode or any(token in logs.stdout + logs.stderr for token in credentials):
                raise RuntimeError("Container startup log privacy check failed")
        if docker("ps", "--all", "--quiet", "--filter", f"id={cid}").strip():
            raise RuntimeError("The managed API session left its container behind")
    print("Verified loopback publication, private context mount, authenticated version and shutdown.")


if __name__ == "__main__":
    main()
