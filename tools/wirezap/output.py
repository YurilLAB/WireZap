"""Write command output and publish complete, owner-private files."""

from contextlib import contextmanager, suppress
import json
import os
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile


def json_text(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, indent=2, sort_keys=True)


@contextmanager
def new_output(destination, *, timestamp=None):
    file = NamedTemporaryFile(dir=destination.parent, prefix=".wirezap-", delete=False)
    temporary = Path(file.name)
    try:
        with file:
            if os.name == "posix" and os.fstat(file.fileno()).st_mode & 0o077:
                raise PermissionError("Output requires private permissions")
            yield file
            file.flush()
            if timestamp is not None and os.utime in os.supports_fd:
                os.utime(file.fileno(), (timestamp, timestamp))
            os.fsync(file.fileno())
        if timestamp is not None and os.utime not in os.supports_fd:
            os.utime(temporary, (timestamp, timestamp))
        # A competing writer (including a dangling symlink) must never be replaced.
        os.link(temporary, destination)
    finally:
        temporary.unlink()


def write_private_diagnostics(destination, diagnostics):
    with new_output(destination) as file:
        file.write((json_text(diagnostics) + "\n").encode("utf-8"))


def write_stdout(text):
    """Return whether the complete report reached the standard output stream."""
    try:
        print(text, flush=True)
    except (OSError, ValueError):
        # The interpreter would retry a failed buffered flush on exit and change the status.
        with suppress(OSError, ValueError):
            sys.stdout.close()
        print("Could not write the report to standard output.", file=sys.stderr)
        return False
    return True
