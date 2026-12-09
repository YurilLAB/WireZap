"""What a test site served and when its state changed, shared by the framework sites.

A page states the version of the state it shows, in ``<meta name="wz-state" content="key=version">``
or, in JSON, as ``"wz-state": "key=version"``. The ledger records when each state changed and every
request the site answered, so a grader can tell whether a page a crawler received was current when
the crawler asked for it.
"""

from bisect import bisect_right
from contextlib import contextmanager
from dataclasses import dataclass
import re
import threading
import time
from urllib.parse import urlsplit


STATE_PATTERNS = (
    re.compile(rb'<meta name="wz-state" content="([^"=]+)=([0-9]+)">'),
    re.compile(rb'"wz-state": ?"([^"=]+)=([0-9]+)"'),
)
VISITOR = "wirezap.visitor"


@dataclass(frozen=True)
class Arrival:
    time: float
    method: str
    path: str
    query: str
    sid: str
    status: int


class Ledger:
    """The state changes and requests of one site."""

    def __init__(self, rotate=None):
        self.start = time.time()
        self.rotate = rotate
        self.lock = threading.RLock()
        self._changes = {}
        self._log = []

    def change(self, key):
        """Record a new version of a state; return it."""
        with self.lock:
            times = self._changes.setdefault(key, [])
            times.append(time.time())
            return len(times)

    def version(self, key):
        """Return the current version of a state."""
        if key == "rotating":
            return max(0, int((time.time() - self.start) // self.rotate))
        with self.lock:
            return len(self._changes.get(key, ()))

    def version_at(self, key, when):
        """Return the version of the state at the given time, and when it took that version."""
        if key == "rotating":
            turn = max(0, int((when - self.start) // self.rotate))
            return turn, self.start + turn * self.rotate
        with self.lock:
            times = list(self._changes.get(key, ()))
        version = bisect_right(times, when)
        return version, times[version - 1] if version else self.start

    def arrive(self, method, target, visitor, status):
        parts = urlsplit(target)
        with self.lock:
            self._log.append(Arrival(time.time(), method, parts.path, parts.query, visitor, status))

    def arrivals(self):
        with self.lock:
            return tuple(self._log)


class Recording:
    """WSGI middleware that records each answered request in the ledger before it is sent.

    The application names the visitor by setting ``environ["wirezap.visitor"]``.
    """

    def __init__(self, app, ledger):
        self.app = app
        self.ledger = ledger

    def __call__(self, environ, start_response):
        status = []

        def starting(line, headers, exc_info=None):
            status.append(int(line.split(" ", 1)[0]))
            return start_response(line, headers, exc_info)

        body = self.app(environ, starting)
        try:
            chunks = list(body)
        finally:
            close = getattr(body, "close", None)
            if close is not None:
                close()
        target = environ.get("PATH_INFO", "") or "/"
        if environ.get("QUERY_STRING"):
            target += "?" + environ["QUERY_STRING"]
        # Record it before answering, so a client that has its response also finds it in the log.
        self.ledger.arrive(environ["REQUEST_METHOD"], target, environ.get(VISITOR, ""), status[-1])
        return chunks


@contextmanager
def serving(server):
    """Serve on a thread until the block ends; the server must listen on 127.0.0.1."""
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def stamp(body):
    """Return the (key, version) a page or JSON document states, or None."""
    for pattern in STATE_PATTERNS:
        match = pattern.search(body)
        if match is not None:
            return match.group(1).decode(), int(match.group(2))
    return None


@dataclass(frozen=True)
class Routes:
    """How a grader reads a site's pages.

    ``route(path)`` names a page or returns None, ``reachable`` names the pages a crawler can
    reach, ``side_effects`` the pages whose GET changes the server state, and
    ``signed_in(name, body)`` tells whether a page was answered for a signed-in visitor.
    """

    route: object
    reachable: frozenset
    side_effects: frozenset
    signed_in: object


@dataclass(frozen=True)
class Site:
    """A running site: where it is, its routes and its ledger."""

    base: str
    ledger: Ledger
    routes: object
    extra: dict

    def arrivals(self):
        return self.ledger.arrivals()

    def version_at(self, key, when):
        return self.ledger.version_at(key, when)
