"""Verify that a packaged Linux build can install every bundled add-on."""

import argparse
import hashlib
import json
import secrets
import socket
import subprocess
import tarfile
import time
from http.client import HTTPConnection, RemoteDisconnected
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory


def extract(archive, install):
    with tarfile.open(archive, "r:gz") as distribution:
        members = distribution.getmembers()
        seen = set()
        for member in members:
            path = PurePosixPath(member.name)
            if (
                not path.parts
                or path.is_absolute()
                or ".." in path.parts
                or "\\" in member.name
                or path in seen
                or not (member.isfile() or member.isdir())
            ):
                raise RuntimeError("The Linux archive contains an unsafe or duplicate entry")
            seen.add(path)
        distribution.extractall(install, members=members, filter="data")


def request(port, key, endpoint):
    connection = HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        connection.request("GET", f"/JSON/{endpoint}/", headers={"X-ZAP-API-Key": key})
        response = connection.getresponse()
        if response.status != 200:
            raise RuntimeError(f"ZAP API request failed with HTTP {response.status}")
        return json.load(response)
    finally:
        connection.close()


def installed_inventory(port, key, zap):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline and zap.poll() is None:
        try:
            return request(port, key, "autoupdate/view/installedAddons")["installedAddons"]
        except (ConnectionRefusedError, RemoteDisconnected, TimeoutError):
            time.sleep(0.25)
    raise RuntimeError("The packaged ZAP API did not start within 60 seconds")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="Path to the verified Linux tar.gz")
    archive = parser.parse_args().archive
    with archive.open("rb") as artifact:
        digest = hashlib.file_digest(artifact, "sha256").hexdigest()
    print(f"Linux archive SHA-256: {digest}  {archive.name}", flush=True)

    with TemporaryDirectory(prefix="wirezap-smoke-") as temporary:
        work = Path(temporary)
        install = work / "install"
        extract(archive, install)
        launchers = list(install.glob("*/zap.sh"))
        if len(launchers) != 1 or not launchers[0].is_file():
            raise RuntimeError("The Linux archive must contain one launcher")
        launcher = launchers[0]
        plugin_files = list((launcher.parent / "plugin").glob("*.zap"))
        expected = {item.name.split("-", 1)[0]: item.name for item in plugin_files}
        if not expected or len(expected) != len(plugin_files) or not all(
            item.is_file() for item in plugin_files
        ):
            raise RuntimeError("The Linux archive has an invalid add-on inventory")

        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        key = secrets.token_hex(32)

        startup_log = work / "startup.log"
        with startup_log.open("w") as log:
            zap = subprocess.Popen(
                [
                    str(launcher),
                    "-daemon",
                    "-silent",
                    "-dir",
                    str(work / "zap-home"),
                    "-host",
                    "127.0.0.1",
                    "-port",
                    str(port),
                    "-config",
                    f"api.key={key}",
                ],
                stdout=log,
                stderr=subprocess.STDOUT,
            )
            try:
                installed = installed_inventory(port, key, zap)
                for item in installed:
                    name = Path(item["file"]).name
                    add_on, status, version = name.removesuffix(".zap").rsplit("-", 2)
                    if version.isdecimal():
                        version += ".0.0"
                    if (item["id"], item["status"], item["version"]) != (add_on, status, version):
                        raise RuntimeError(f"Loaded add-on metadata does not match {name}")
                actual = {
                    item["id"]: Path(item["file"]).name
                    for item in installed
                    if item["installationStatus"] == "INSTALLED"
                }
                if actual != expected or len(installed) != len(expected):
                    raise RuntimeError(
                        f"Installed add-ons differ from the archive: {actual} != {expected}"
                    )
                shutdown = request(port, key, "core/action/shutdown")
                if shutdown.get("Result") != "OK" or zap.wait(timeout=15) != 0:
                    raise RuntimeError("The packaged application did not shut down successfully")
                print(f"Verified {len(actual)} installed add-ons and a clean shutdown")
            finally:
                if zap.poll() is None:
                    zap.terminate()
                    try:
                        zap.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        zap.kill()
                        zap.wait()
                for line in startup_log.read_text(errors="replace").splitlines():
                    print("ZAP |", line.replace(key, "[redacted]"))


if __name__ == "__main__":
    main()
