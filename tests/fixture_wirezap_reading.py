"""Loopback reading index with three terminal documents and a fixed handoff vocabulary."""

import base64
from contextlib import contextmanager
import hashlib

from fixture_wirezap_site_pair import ROUTES, _Handler, _Site, _html, _running_site


_LEAF_BODIES = {
    "guide": _html("Field guide", "<p>The first edition describes the coastal walking routes.</p>"),
    "archive": _html("Archive", "<p>The March edition records the original track distances.</p>"),
    "release-notes": _html("Release notes", "<p>The June edition adds a distance table.</p>"),
}
LEAF_IDS = frozenset(_LEAF_BODIES)
_SCRIPT = "document.querySelector('button').onclick=()=>location.assign(['', 'extras', 'release-notes'].join('/'));"
_STATIC_CSP = "default-src 'none'; img-src data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
_SCRIPT_HASH = base64.b64encode(hashlib.sha256(_SCRIPT.encode()).digest()).decode()
_INDEX_CSP = _STATIC_CSP + f"; script-src 'sha256-{_SCRIPT_HASH}'"


def reading_body(leaf_id):
    """Return the canonical bytes of this fixture edition's public leaf."""
    if not isinstance(leaf_id, str) or leaf_id not in LEAF_IDS:
        raise ValueError("Unknown reading document")
    return _LEAF_BODIES[leaf_id]


def _completed_ids(completed):
    if not isinstance(completed, (set, frozenset)):
        raise ValueError("Expected a set of known reading documents")
    ids = frozenset(completed)
    if not ids <= LEAF_IDS:
        raise ValueError("Expected a set of known reading documents")
    return ids


def reading_index(completed):
    """Return the canonical index bytes for this set of completed leaves."""
    completed = _completed_ids(completed)
    controls = []
    if "guide" not in completed:
        controls.append('<a href="/guide">Field guide</a>')
    if "archive" not in completed:
        controls.append('<details><summary>Earlier editions</summary><a href="guide/topics/archive">Archive</a></details>')
    if "release-notes" not in completed:
        controls.append('<button type="button">Release notes</button>' + f'<script>{_SCRIPT}</script>')
    return _html("Reading room", '<nav aria-label="Reading list">' + "".join(controls) + "</nav>")


class _ReadingHandler(_Handler):
    def do_GET(self):
        path = self._path()
        if path == "/":
            self._reply(path, False, 200, self.server.index, csp=self.server.index_csp)
        elif ROUTES.get(path) in LEAF_IDS:
            self._reply(path, False, 200, reading_body(ROUTES[path]), csp=_STATIC_CSP)
        else:
            self._reply(path, False, 404, csp=_STATIC_CSP)

    do_HEAD = do_GET

    def do_POST(self):
        path = self._path()
        self._reply(path, False, 405 if path == "/" or ROUTES.get(path) in LEAF_IDS else 404, csp=_STATIC_CSP)


@contextmanager
def _reading_site(completed):
    site = _Site("good", _ReadingHandler)
    site.completed = completed
    site.index = reading_index(completed)
    site.index_csp = _STATIC_CSP if "release-notes" in completed else _INDEX_CSP
    with _running_site(site):
        yield site


def reading_site(completed=frozenset()):
    """Start a fresh local index omitting the navigation controls for completed leaves."""
    return _reading_site(_completed_ids(completed))
