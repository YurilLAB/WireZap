"""Server-authenticated role changes for the isolated Firefox evidence fixture."""

from collections import Counter
from hashlib import sha256
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import secrets
from threading import Thread

from tools.wirezap.browser_map import summarize


class RoleSite(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        cookie = SimpleCookie(self.headers.get("Cookie", "")).get("session")
        role = self.server.sessions.get(cookie.value if cookie else None, "guest")
        self.server.arrivals.append((self.path, role))
        if self.path == "/identity":
            body = role.encode()
            status = 401 if role == "guest" else 200
        elif self.path == "/panel" and role == "guest":
            self.send_response(303)
            self.send_header("Location", "/sign-in")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        elif self.path in ("/panel", "/sign-in"):
            title = "Sign in" if self.path == "/sign-in" else f"Workspace for {role}"
            body = ('<!doctype html><title>Fixture</title><link rel="icon" href="data:,">'
                    f'<h1>{title}</h1>').encode()
            status = 200
        else:
            self.send_error(404)
            return
        self.send_response(status)
        self.send_header("Content-Type", "text/plain" if self.path == "/identity" else "text/html")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def identity(page, origin):
    response = page.request.get(origin + "/identity")
    role = response.text()
    assert role in ("reader", "reviewer", "guest")
    assert response.status == (401 if role == "guest" else 200)
    return {"role_id": role, "verified": response.status == 200}


def observe(page, origin, nav, expected_role):
    """Use a separate server identity check alongside the actual final URL and visible heading."""
    from playwright.sync_api import expect

    response = page.goto(origin + "/panel")
    signed_in = expected_role != "guest"
    location = "panel" if signed_in else "sign-in"
    assert response is not None and response.status == 200
    assert response.url == page.url == origin + "/" + location
    assert (response.request.redirected_from is None) == signed_in
    if not signed_in:
        redirect = response.request.redirected_from.response()
        assert redirect.url == origin + "/panel" and redirect.status == 303
    heading = page.get_by_role("heading", level=1)
    expect(heading).to_have_text(f"Workspace for {expected_role}" if signed_in else "Sign in")
    expect(heading).to_be_visible()
    expect(heading).to_be_in_viewport()
    observed = identity(page, origin)
    assert observed["role_id"] == expected_role
    navigation = {"location_id": location, "navigation_id": nav}
    return [
        {"kind": "response", "location_id": location, "status": response.status, "in_scope": True},
        {"kind": "navigation", **navigation, "in_scope": True},
        {"kind": "visible", **navigation, "condition_id": "heading",
         "role_id": observed["role_id"], "identity_verified": observed["verified"],
         "document_visible": page.evaluate("document.visibilityState === 'visible'"),
         "element_visible": heading.is_visible(), "in_viewport": True},
    ]


def check_report(role, context, events, visible, reasons):
    inventory = json.dumps({
        "schema_version": 1, "run_id": "role-fixture", "context_id": context, "tab_id": "panel-tab",
        "role_id": role, "states": [{"location_id": "panel", "condition_id": "heading"}],
    }).encode()
    capture = {
        "schema_version": 1, "run_id": "role-fixture", "context_id": context,
        "inventory_sha256": sha256(inventory).hexdigest(), "event_count": len(events),
        "stop_reason": "exhausted",
        "events": [{"seq": i, "tab_id": "panel-tab", **e} for i, e in enumerate(events, 1)],
    }
    report = summarize(inventory, json.dumps(capture).encode())
    assert report["states"] == {"expected": 1, "visible": visible, "unverified": 1 - visible}
    assert report["locations"] == {"expected": 1, "navigated": visible, "with_http_response": visible,
                                   "referenced": 0}
    assert report["reasons"] == reasons, (role, context, report["reasons"], reasons)
    assert report["status"] == ("incomplete" if reasons else "complete")


def open_role(context, origin, role, token):
    assert not context.cookies()
    context.add_cookies([{"name": "session", "value": token, "url": origin,
                          "httpOnly": True, "sameSite": "Strict"}])
    page = context.new_page()
    page.set_default_timeout(5000)
    who = identity(page, origin)
    assert who == {"role_id": role, "verified": True}
    events = [{"kind": "identity", **who}, *observe(page, origin, "initial", role)]
    check_report(role, role + "-context", events, 1, [])
    return page, events


def check_roles(browser):
    """Give two fresh contexts separate HttpOnly session cookies and expire one on the server."""
    if not __debug__:
        raise RuntimeError("Run the Firefox role fixture with Python assertions enabled.")
    with ThreadingHTTPServer(("127.0.0.1", 0), RoleSite) as server:
        origin = f"http://127.0.0.1:{server.server_port}"
        tokens = {role: secrets.token_hex(24) for role in ("reader", "reviewer")}
        server.sessions = {token: role for role, token in tokens.items()}
        server.arrivals = []
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            with browser.new_context() as reader, browser.new_context() as reviewer:
                reader_page, reader_events = open_role(reader, origin, "reader", tokens["reader"])
                reviewer_page, reviewer_events = open_role(reviewer, origin, "reviewer", tokens["reviewer"])
                # A visible heading at the same URL in another role cannot credit this inventory.
                check_report("reader", "reviewer-context", reviewer_events, 0,
                             ["final_identity_unverified", "states_unverified"])
                del server.sessions[tokens["reader"]]
                assert reader.cookies()[0]["value"] == tokens["reader"]
                reader_events.extend(observe(reader_page, origin, "expired", "guest"))
                check_report("reader", "reader-context", reader_events, 1, ["final_identity_unverified"])
                reviewer_events.extend(observe(reviewer_page, origin, "still-active", "reviewer"))
                check_report("reviewer", "reviewer-context", reviewer_events, 1, [])
        finally:
            server.shutdown()
            thread.join()
        assert Counter(server.arrivals) == {
            ("/identity", "reader"): 2, ("/panel", "reader"): 1,
            ("/identity", "reviewer"): 3, ("/panel", "reviewer"): 2,
            ("/identity", "guest"): 1, ("/panel", "guest"): 1, ("/sign-in", "guest"): 1,
        }, server.arrivals
    print("Role fixture passed on the same panel URL for two server-verified roles, a wrong-role "
          "inventory, and an expired session redirected to an unlisted sign-in page.")
