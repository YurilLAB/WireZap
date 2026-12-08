"""Write command output and publish complete, owner-private files."""

from contextlib import contextmanager, suppress
import errno
import json
import os
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile


def json_text(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, indent=2, sort_keys=True)


def sync_directory(directory):
    """Persist the directory's entries, as fsync on a file does not cover its name.

    Windows offers no directory flush through os. Like PostgreSQL, ignore only the errors
    that mean a system cannot open or flush a directory; any other error means unknown state.
    """
    if os.name != "posix":
        return
    try:
        descriptor = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except (PermissionError, IsADirectoryError):
        return
    try:
        os.fsync(descriptor)
    except OSError as error:
        if error.errno not in (errno.EBADF, errno.EINVAL):
            raise
    finally:
        os.close(descriptor)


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
        try:
            sync_directory(destination.parent)
        except OSError:
            # Withdraw our own entry if its name may not survive a crash, so failure publishes nothing.
            with suppress(OSError):
                if os.path.samestat(os.lstat(destination), os.stat(temporary)):
                    os.unlink(destination)
            raise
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
