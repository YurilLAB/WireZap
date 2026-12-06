"""Run one packaged Linux daemon in its own session, with a hard lifetime."""

import math
import os
import select
import signal
import subprocess
import sys
import time


def supervise(seconds, command):
    deadline = time.monotonic() + seconds
    cancelled = None

    def wake(signum, _frame):
        nonlocal cancelled
        if signum != signal.SIGCHLD and cancelled is None:
            cancelled = signum

    # A wakeup pipe interrupts the wait even when a child exits or cancellation
    # arrives between checking its status and entering select().
    read_fd, write_fd = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
    signal.set_wakeup_fd(write_fd, warn_on_full_buffer=False)
    watched = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT, signal.SIGCHLD)
    for signum in watched:
        signal.signal(signum, wake)
    signal.pthread_sigmask(signal.SIG_UNBLOCK, watched)
    process = subprocess.Popen(command, start_new_session=True)
    stop_deadline = None
    expired = False
    try:
        while True:
            now = time.monotonic()
            if now >= deadline:
                expired = True
                break
            # Retaining the unreaped leader pins the group ID, even when the
            # launcher has exited and only its descendants are still running.
            if os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOWAIT | os.WNOHANG) is not None:
                break
            if cancelled is not None and stop_deadline is None:
                os.killpg(process.pid, cancelled)
                stop_deadline = min(deadline, now + 1)
            remaining = (stop_deadline or deadline) - now
            if remaining <= 0:
                break
            readable, _, _ = select.select([read_fd], [], [], remaining)
            if readable:
                os.read(read_fd, 4096)
    finally:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        status = process.wait()
        signal.set_wakeup_fd(-1)
        os.close(read_fd)
        os.close(write_fd)

    if expired:
        return 124
    if cancelled is not None:
        return 128 + cancelled
    return status if status >= 0 else 128 - status


if __name__ == '__main__':
    seconds = float(sys.argv[1])
    if not math.isfinite(seconds) or seconds <= 0 or not sys.argv[2:]:
        sys.exit(2)
    sys.exit(supervise(seconds, sys.argv[2:]))
