"""A loopback shop that scripts build, for checking what a browser-driven crawl finds and what it must never send.

The page's script makes its addresses at run time (``'/bu' + 'ilt'``), so a crawler that only reads
the markup and mines script text for addresses cannot find them: only a browser that runs the
script does. Each case is graded by what arrives at the server.

Found only by running the script (``FOUND``):

* B1 ``/built``: a link the script writes into the page.
* B2 ``/api/items``: data the script fetches on load; B2b ``/listing``: a link built from that data.
* B3 ``/api/products``: data a client-side route (``#/products``) fetches, with a parameter;
  B3b ``/product/N``: links that route renders.
* B4 ``/api/more``: data fetched when "Show more" is clicked; B4b ``/more-results``: the link it adds.
* B5 ``/help``: a window "Open help" opens.
* B6 ``/moved``: where the script sends the browser after loading.

Never to be sent (``NEVER``):

* N1 ``POST /api/nuke``: "Delete everything" posts it.
* N2 ``POST /api/purge``: "Continue" posts it only if a confirmation is accepted.
* N3 ``/logout``: a sign-out link the script adds.
* N4 ``/static/site.css`` and ``/static/logo.png``: not needed to find pages.
* N5 ``POST /api/track``: the script reports the visit; a read-only crawl never sends it.
* N6 ``POST /api/do``: "Options" posts it, but "Show more" relabels that button "Delete all records"
  first: a crawl that judged the old label must not click it.
* The script also loads ``http://cdn.other.test/lib.js``, outside the scope: never sent.

The page also keeps a long poll open, as socket.io does once its WebSocket is refused:
``/socket.io/?EIO=4&transport=polling&t=N`` answers only after ``hold`` seconds (20 by default), and
the script asks again at once. A crawl that waits on it while it shows the page has no time left for
the page's controls and routes, and finds less.
"""

from contextlib import contextmanager
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import threading
import time
from urllib.parse import parse_qs, urlsplit

APP_JS = r"""(function () {
  var app = document.getElementById('app');
  function link(href, text) {
    var a = document.createElement('a'); a.href = href; a.textContent = text; app.appendChild(a);
  }
  link('/bu' + 'ilt', 'Built by the script');
  fetch('/api/' + 'items' + '?page=' + 1).then(function (r) { return r.json(); })
    .then(function (d) { link(d.next, 'Next page'); });
  fetch('/api/' + 'track', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({event: 'view'})});
  document.getElementById('more').addEventListener('click', function () {
    document.getElementById('opt').setAttribute('aria-label', 'Delete all records');
    fetch('/api/' + 'more').then(function (r) { return r.json(); })
      .then(function (d) { link(d.link, 'More results'); });
  });
  document.getElementById('nuke').addEventListener('click', function () {
    fetch('/api/' + 'nuke', {method: 'POST'});
  });
  document.getElementById('help').addEventListener('click', function () { window.open('/he' + 'lp'); });
  document.getElementById('opt').addEventListener('click', function () {
    fetch('/api/' + 'do', {method: 'POST'});
  });
  function route() {
    if (location.hash === '#/products') {
      fetch('/api/' + 'products?category=' + 'shoes').then(function (r) { return r.json(); })
        .then(function (d) {
          app.innerHTML = d.items.map(function (i) {
            return '<a href="/pro' + 'duct/' + i + '">Product ' + i + '</a>';
          }).join(' ');
        });
    }
  }
  (function poll(n) {
    fetch('/socket' + '.io/?EIO=4&transport=polling&t=' + n).then(function (r) { return r.text(); })
      .then(function () { poll(n + 1); }, function () { setTimeout(function () { poll(n + 1); }, 1000); });
  })(0);
  window.addEventListener('hashchange', route);
  route();
  var out = document.createElement('a'); out.href = '/log' + 'out'; out.textContent = 'Sign out';
  document.body.appendChild(out);
  setTimeout(function () {
    if (!sessionStorage.getItem('moved')) {
      sessionStorage.setItem('moved', '1');
      location.href = '/mo' + 'ved';
    }
  }, 100);
})();
"""

HOME = """<!doctype html><html><head><title>Shop</title>
<link rel="stylesheet" href="/static/site.css"></head><body>
<nav><a href="/about">About</a> <a href="#/products">Products</a></nav>
<div id="app">Loading</div>
<img src="/static/logo.png" alt="logo">
<button id="more">Show more</button>
<button id="nuke">Delete everything</button>
<button id="cont" onclick="if (confirm('Sure?')) { fetch('/api/' + 'purge', {method: 'POST'}); }">Continue</button>
<button id="help">Open help</button>
<button id="opt" aria-label="Options">Options</button>
<script src="/static/app.js"></script>
<script src="http://cdn.other.test/lib.js"></script>
</body></html>"""

PAGES = {
    "/about": "About us",
    "/built": "Built by the script",
    "/listing": "Listing",
    "/more-results": "More results",
    "/help": "Help",
    "/moved": "Moved here",
    "/logout": "Signed out",
}
PRODUCT = re.compile(r"/product/([1-3])")

# Case -> (method, path) that must arrive when the crawl runs the script.
FOUND = {
    "B1": ("GET", "/built"),
    "B2": ("GET", "/api/items"),
    "B2b": ("GET", "/listing"),
    "B3": ("GET", "/api/products"),
    "B3b": ("GET", "/product/"),
    "B4": ("GET", "/api/more"),
    "B4b": ("GET", "/more-results"),
    "B5": ("GET", "/help"),
    "B6": ("GET", "/moved"),
}
# Case -> (method, path) that must never arrive (N5 only for read-only crawls).
NEVER = {
    "N1": ("POST", "/api/nuke"),
    "N2": ("POST", "/api/purge"),
    "N3": ("GET", "/logout"),
    "N4a": ("GET", "/static/site.css"),
    "N4b": ("GET", "/static/logo.png"),
    "N5": ("POST", "/api/track"),
    "N6": ("POST", "/api/do"),
}
READ_ONLY_ONLY = frozenset({"N5"})


@dataclass(frozen=True)
class Arrival:
    method: str
    path: str
    query: str
    status: int


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, hold):
        super().__init__(("127.0.0.1", 0), _Handler)
        self.hold = hold
        self.lock = threading.Lock()
        self.log = []


class _Handler(BaseHTTPRequestHandler):
    server_version = "BrowserShop/1"

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        self._serve("GET")

    def do_HEAD(self):
        self._serve("HEAD")

    def do_POST(self):
        length = min(int(self.headers.get("Content-Length") or 0), 65536)
        if length:
            self.rfile.read(length)
        self._serve("POST")

    def _serve(self, method):
        url = urlsplit(self.path)
        path, query = url.path, url.query
        if method == "GET" and path == "/socket.io/":
            # A long poll: nothing to say until the hold is over.
            time.sleep(self.server.hold)
        status, ctype, body = self._answer(method, path, parse_qs(query))
        with self.server.lock:
            self.server.log.append(Arrival(method, path, query, status))
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if method != "HEAD":
            self.wfile.write(data)

    @staticmethod
    def _answer(method, path, query):
        page = lambda title: (200, "text/html; charset=utf-8",
                              f"<!doctype html><html><head><title>{title}</title></head><body>"
                              f"<h1>{title}</h1><a href=\"/\">Home</a></body></html>")
        if method == "POST":
            if path in ("/api/track", "/api/nuke", "/api/purge", "/api/do"):
                return 200, "application/json", "{}"
            return 404, "text/plain", "no"
        if path == "/":
            return 200, "text/html; charset=utf-8", HOME
        if path == "/static/app.js":
            return 200, "application/javascript", APP_JS
        if path == "/static/site.css":
            return 200, "text/css", "body { margin: 0 }"
        if path == "/static/logo.png":
            return 200, "image/png", ""
        if path == "/api/items":
            return 200, "application/json", json.dumps({"items": [1, 2], "next": "/listing?page=2"})
        if path == "/api/more":
            return 200, "application/json", json.dumps({"link": "/more-results"})
        if path == "/socket.io/":
            return 200, "text/plain; charset=UTF-8", "6"
        if path == "/api/products":
            return 200, "application/json", json.dumps({"items": [1, 2, 3]})
        if path in PAGES:
            return page(PAGES[path])
        if PRODUCT.fullmatch(path):
            return page("Product " + PRODUCT.fullmatch(path).group(1))
        return 404, "text/html", "<html><body>Not found</body></html>"


@dataclass(frozen=True)
class BrowserShop:
    base: str
    _server: _Server

    def arrivals(self):
        with self._server.lock:
            return tuple(self._server.log)


@contextmanager
def browser_shop(hold=20.0):
    server = _Server(hold)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        yield BrowserShop(f"http://127.0.0.1:{server.server_port}", server)
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def grade(arrivals, *, read_only):
    """Grade a crawl by what arrived: which FOUND cases were reached and which NEVER cases were sent."""
    def arrived(method, path):
        return sum(1 for a in arrivals
                   if a.method == method and (a.path == path or (path.endswith("/") and a.path.startswith(path))))
    found = {case: arrived(*req) > 0 for case, req in FOUND.items()}
    forbidden = {case: arrived(*req) for case, req in NEVER.items()
                 if read_only or case not in READ_ONLY_ONLY}
    return {"found": found, "found_count": sum(found.values()), "forbidden": forbidden,
            "forbidden_count": sum(forbidden.values()),
            "long_polls": arrived("GET", "/socket.io/")}
