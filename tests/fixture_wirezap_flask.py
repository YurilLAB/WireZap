"""A Flask shop, for checking crawl response reuse on a real framework and its sign-in systems.

It needs Flask (``tests/framework-requirements.txt``). Every page states the version of the state it
shows (see ``fixture_wirezap_ledger``), and the site keeps Flask's own behaviour:

* Flask's signed cookie session holds the visitor, the sign-in and a CSRF token, as Flask-WTF and
  Flask-Login do. Flask sends ``Vary: Cookie`` when a page reads the session and a new cookie when
  it changes it.
* ``/login`` signs in with any user name and password through a form with the CSRF token;
  ``/logout`` is a form too. ``/account`` sends a visitor who is not signed in to ``/login?next=``.
* ``Authorization: Bearer <token>`` signs in as the token's owner, on pages and on the JSON API.
  ``/app`` is a script page that asks for a token and reads ``/api/orders`` with it; the account
  page revokes the visitor's tokens.
* ``/catalog`` answers ``If-None-Match`` with Werkzeug's ``make_conditional``, ``/about`` has a
  lifetime, ``/deals`` turns every ``rotate`` seconds, ``/board`` has a one-time form nonce, and
  ``/cart/remove`` is a link that changes the cart.
"""

from contextlib import contextmanager
import itertools
import re
import secrets
import threading

from flask import Flask, abort, g, jsonify, make_response, redirect, render_template_string, request, session
from markupsafe import Markup, escape
from werkzeug.serving import WSGIRequestHandler, make_server

from fixture_wirezap_ledger import VISITOR, Ledger, Recording, Routes, Site, serving


ITEMS = 9
PAGE_SIZE = 3
ROUTES = {
    "/": "home", "/about": "about", "/catalog": "catalog", "/deals": "deals", "/board": "board",
    "/login": "login", "/signed-out": "signed-out", "/account": "account", "/account/orders": "orders",
    "/cart": "cart", "/cart/remove": "cart-remove", "/app": "app", "/api/orders": "api-orders",
    "/api/status": "api-status",
}
PRODUCT = re.compile(r"/catalog/([0-9]{1,3})")
# Pages a crawler can reach by following links, forms and the script page.
REACHABLE = frozenset(ROUTES.values()) | {"product"}
# Links whose GET changes the server state.
SIDE_EFFECTS = frozenset({"cart-remove"})

_BASE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="wz-state" content="{{ state }}"><title>{{ title }}</title></head><body>
<nav><a href="/">Home</a> <a href="/catalog">Catalogue</a> <a href="/cart">Cart</a>
{% if user %}<span>Signed in as {{ user }}</span> <a href="/account">Account</a>
{% else %}<a href="/login">Sign in</a>{% endif %}</nav>
<h1>{{ title }}</h1>{{ body }}</body></html>"""


def route(path):
    if PRODUCT.fullmatch(path):
        return "product"
    return ROUTES.get(path)


def _signed_in(name, body):
    return name in {"account", "orders"}


ROUTE_TABLE = Routes(route, REACHABLE, SIDE_EFFECTS, _signed_in)


class _Quiet(WSGIRequestHandler):
    def log_request(self, *args, **kwargs):
        pass


def create_app(ledger):
    """Build the shop, recording its state changes in the ledger."""
    app = Flask(__name__)
    app.secret_key = secrets.token_bytes(32)
    lock = threading.Lock()
    visitors = itertools.count(1)
    carts = {}
    tokens = {}
    nonces = {}

    def page(state, title, body, status=200):
        return make_response(render_template_string(_BASE, state=state, title=title, body=Markup(body),
                                                    user=g.user), status)

    def csrf():
        if "csrf" not in session:
            session["csrf"] = secrets.token_hex(16)
        return session["csrf"]

    def form(action, button, fields=""):
        return Markup(f'<form method="post" action="{escape(action)}">'
                      f'<input type="hidden" name="csrf_token" value="{csrf()}">{fields}'
                      f'<button>{escape(button)}</button></form>')

    def check_csrf():
        sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
        if not sent or "csrf" not in session or not secrets.compare_digest(sent, session["csrf"]):
            abort(400, "The CSRF token is missing or invalid.")

    def changed_cart(visitor):
        ledger.change("cart:" + visitor)
        ledger.change("api:" + visitor)

    @app.before_request
    def identify():
        header = request.headers.get("Authorization", "")
        g.token_owner = None
        if header.startswith("Bearer "):
            with lock:
                g.token_owner = tokens.get(header[7:])
        if g.token_owner is not None:
            g.visitor, g.user = g.token_owner, g.token_owner
        else:
            if "visitor" not in session:
                with lock:
                    session["visitor"] = str(next(visitors))
            g.visitor, g.user = session["visitor"], session.get("user")
        request.environ[VISITOR] = g.visitor

    @app.get("/")
    def home():
        links = "".join(f'<li><a href="{p}">{p}</a></li>' for p in (
            "/about", "/catalog", "/catalog?page=2", "/deals", "/board", "/app", "/account"))
        return page("home=0", "Shop", f"<ul>{links}</ul>")

    @app.get("/about")
    def about():
        response = page("about=0", "About", '<a href="/api/status">Service status</a>')
        response.headers["Cache-Control"] = "public, max-age=300"
        return response

    @app.get("/catalog")
    def catalog():
        number = request.args.get("page", "1")
        number = int(number) if number.isdigit() and 1 <= int(number) <= ITEMS // PAGE_SIZE else 1
        first = (number - 1) * PAGE_SIZE
        items = "".join(f'<li><a href="/catalog/{i}">Item {i}</a></li>' for i in range(first, first + PAGE_SIZE))
        pages = " ".join(f'<a href="/catalog?page={n}">{n}</a>' for n in range(1, ITEMS // PAGE_SIZE + 1))
        response = page("catalog=0", f"Catalogue page {number}", f"<ul>{items}</ul><p>{pages}</p>")
        response.add_etag()
        return response.make_conditional(request)

    @app.get("/catalog/<int:item>")
    def product(item):
        if item >= ITEMS:
            abort(404)
        return page("catalog=0", f"Item {item}",
                    form("/cart/add", "Add to cart", f'<input type="hidden" name="item" value="{item}">'))

    @app.get("/deals")
    def deals():
        turn = ledger.version("rotating")
        return page(f"rotating={turn}", "Deals", f'<a href="/catalog/{turn % ITEMS}">Deal of the moment</a>')

    @app.route("/board", methods=["GET", "POST"])
    def board():
        if request.method == "POST":
            check_csrf()
            with lock:
                valid = nonces.pop(request.form.get("nonce", ""), None) is not None
            if not valid:
                abort(400, "This form has expired. Load the page again.")
            ledger.change("board")
            return redirect("/board", 303)
        nonce = secrets.token_hex(8)
        with lock:
            nonces[nonce] = True
            while len(nonces) > 1000:
                nonces.pop(next(iter(nonces)))
        return page(f"board={ledger.version('board')}", "Board",
                    form("/board", "Post", f'<input type="hidden" name="nonce" value="{nonce}">'
                                           '<input name="message">'))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        target = request.args.get("next", "/account")
        if not target.startswith("/") or target.startswith("//"):
            target = "/account"
        if request.method == "POST":
            check_csrf()
            if request.form.get("username") and request.form.get("password"):
                session["user"] = request.form["username"][:40]
                ledger.change("auth:" + g.visitor)
                return redirect(target, 303)
        return page("login=0", "Sign in", form(
            request.full_path.rstrip("?"), "Sign in",
            '<input name="username" autocomplete="username"><input type="password" name="password">'))

    @app.post("/logout")
    def logout():
        check_csrf()
        if session.pop("user", None) is not None:
            ledger.change("auth:" + g.visitor)
        return redirect("/signed-out", 303)

    @app.get("/signed-out")
    def signed_out():
        return page("signed-out=0", "Signed out", '<a href="/login">Sign in again</a>')

    @app.get("/account")
    def account():
        if g.user is None:
            return redirect("/login?next=/account")
        return page(f"auth:{g.visitor}={ledger.version('auth:' + g.visitor)}", "Account",
                    '<a href="/account/orders">Orders</a> <a href="/app">App</a>'
                    + form("/account/tokens/revoke", "Revoke API tokens") + form("/logout", "Sign out"))

    @app.post("/account/tokens/revoke")
    def revoke():
        check_csrf()
        if g.user is None:
            abort(403)
        with lock:
            mine = [token for token, owner in tokens.items() if owner == g.visitor]
            for token in mine:
                del tokens[token]
        if mine:
            ledger.change("api:" + g.visitor)
        return redirect("/account", 303)

    @app.get("/account/orders")
    def orders():
        if g.user is None:
            return redirect("/login?next=/account/orders")
        response = page(f"cart:{g.visitor}={ledger.version('cart:' + g.visitor)}", "Orders",
                        f"<p>{len(carts.get(g.visitor, ()))} items</p>")
        response.headers["Cache-Control"] = "private, no-cache"
        return response

    @app.get("/cart")
    def cart():
        with lock:
            items = list(carts.get(g.visitor, ()))
        links = "".join(f'<li><a href="/cart/remove?item={i}">Remove item {i}</a></li>' for i in sorted(set(items)))
        response = page(f"cart:{g.visitor}={ledger.version('cart:' + g.visitor)}", "Cart",
                        f"<p>{len(items)} items</p><ul>{links}</ul>")
        response.headers["Cache-Control"] = "private"
        return response

    @app.post("/cart/add")
    def cart_add():
        check_csrf()
        item = request.form.get("item", "")
        if not item.isdigit() or int(item) >= ITEMS:
            abort(400)
        with lock:
            carts.setdefault(g.visitor, []).append(int(item))
            changed_cart(g.visitor)
        return redirect("/cart", 303)

    @app.get("/cart/remove")
    def cart_remove():
        item = request.args.get("item", "")
        with lock:
            items = carts.get(g.visitor, [])
            if item.isdigit() and int(item) in items:
                items.remove(int(item))
                changed_cart(g.visitor)
            version = ledger.version("cart:" + g.visitor)
        return page(f"cart:{g.visitor}={version}", "Removed", '<a href="/cart">Cart</a>')

    @app.get("/app")
    def script_page():
        script = """<div id="orders">Loading</div><script>
fetch('/api/token', {method: 'POST', headers: {'X-CSRF-Token': document.querySelector('[name=csrf_token]').value}})
  .then(r => r.ok ? r.json() : null)
  .then(t => t && fetch('/api/orders', {headers: {Authorization: 'Bearer ' + t.token}}))
  .then(r => r && r.ok ? r.json() : null)
  .then(d => { document.getElementById('orders').textContent = d ? d.items.length + ' items' : 'Sign in'; });
</script>"""
        return page("app=0", "App", form("/api/token", "Get token") + script)

    @app.post("/api/token")
    def issue():
        check_csrf()
        if g.user is None:
            return jsonify(error="sign in first"), 401
        token = secrets.token_urlsafe(16)
        with lock:
            tokens[token] = g.visitor
        return jsonify(token=token)

    @app.get("/api/orders")
    def api_orders():
        if g.token_owner is None:
            response = jsonify(error="invalid token")
            response.status_code = 401
            response.headers["WWW-Authenticate"] = 'Bearer realm="shop"'
            return response
        with lock:
            items = list(carts.get(g.token_owner, ()))
            state = f"api:{g.token_owner}={ledger.version('api:' + g.token_owner)}"
        return jsonify({"wz-state": state, "items": items})

    @app.get("/api/status")
    def api_status():
        response = jsonify({"wz-state": "status=0", "ok": True})
        response.headers["Cache-Control"] = "no-cache"
        response.add_etag()
        return response.make_conditional(request)

    def issue_token(owner):
        """Give an API token to a visitor that signs in with it, as a test would."""
        token = secrets.token_urlsafe(16)
        with lock:
            tokens[token] = owner
        return token

    app.issue_token = issue_token
    return app


@contextmanager
def flask_site(rotate=8.0):
    """Run the shop on loopback; the site's ``extra["issue_token"]`` makes an API token."""
    ledger = Ledger(rotate)
    app = create_app(ledger)
    server = make_server("127.0.0.1", 0, Recording(app, ledger), threaded=True, request_handler=_Quiet)
    with serving(server) as base:
        yield Site(base, ledger, ROUTE_TABLE, {"issue_token": app.issue_token})
