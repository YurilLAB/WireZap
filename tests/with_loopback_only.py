"""Run a local test in a fresh Linux network namespace with loopback only."""

import errno
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys


def configure_loopback():
    import fcntl

    get_flags, set_flags, interface_up = 0x8913, 0x8914, 1
    request = struct.pack("16sh22x", b"lo", 0)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        response = fcntl.ioctl(control, get_flags, request)
        flags = struct.unpack_from("h", response, 16)[0]
        request = struct.pack("16sh22x", b"lo", flags | interface_up)
        fcntl.ioctl(control, set_flags, request)


def run_inside_namespace(outer_namespace, command):
    if os.readlink("/proc/self/ns/net") == outer_namespace:
        raise SystemExit("Expected a new network namespace.")
    devices = Path("/proc/net/dev").read_text().splitlines()[2:]
    if [line.split(":", 1)[0].strip() for line in devices] != ["lo"]:
        raise SystemExit("Expected loopback to be the only network interface.")
    configure_loopback()

    for family, address in ((socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")):
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as probe:
                # This only asks the kernel for a route. The socket sends no datagrams.
                probe.connect((address, 9))
        except OSError as error:
            if error.errno not in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EAFNOSUPPORT):
                raise
        else:
            raise SystemExit("The namespace has an unexpected non-loopback route.")

    print("Verified a fresh Linux namespace with loopback only.", flush=True)
    os.execvp(command[0], command)


def main(args):
    if sys.platform != "linux" or not args:
        raise SystemExit("Pass a local test command on Linux.")
    if args[0] == "--inside":
        if len(args) < 3:
            raise SystemExit("A namespace and local test command are required.")
        run_inside_namespace(args[1], args[2:])

    namespace = os.readlink("/proc/self/ns/net")
    return subprocess.run([
        "unshare", "-Urn", "--", sys.executable, str(Path(__file__).resolve()),
        "--inside", namespace, *args,
    ], check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
