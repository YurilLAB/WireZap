"""A Django library, for checking crawl response reuse on a real framework and its sign-in systems.

It needs Django (``tests/framework-requirements.txt``). Every page states the version of the state it
shows (see ``fixture_wirezap_ledger``), and the site uses Django's own parts as they ship:

* ``django.contrib.auth``'s ``LoginView`` and ``LogoutView`` (both ``never_cache``; signing out is a
  POST), a sign-up form that signs the new reader in, and ``login_required`` pages that send a
  visitor who is not signed in to ``/accounts/login/?next=``. Signing in starts a new session.
* The session and CSRF middleware (``Vary: Cookie``, a masked CSRF token in every form, a 403 for
  a form without one), the messages framework, ``ConditionalGetMiddleware`` (an ``ETag`` on every
  page and 304 for ``If-None-Match``) and ``CommonMiddleware``'s redirect to the trailing slash.
* ``/about/`` has a lifetime, ``/news/`` turns every ``rotate`` seconds, borrowing and returning
  are forms, and ``/shelf/renew/`` is a link that changes the shelf.

Django is configured once per process; each ``django_site()`` starts from an empty database.
"""

from contextlib import contextmanager
import itertools
import logging
from pathlib import Path
import re
import secrets
from tempfile import TemporaryDirectory
import threading

from fixture_wirezap_ledger import VISITOR, Ledger, Recording, Routes, Site, serving


BOOKS = 9
PAGE_SIZE = 3
ROUTES = {
    "/": "home", "/about/": "about", "/books/": "catalogue", "/news/": "news", "/shelf/": "shelf",
    "/shelf/renew/": "renew", "/accounts/login/": "login", "/accounts/register/": "register",
}
BOOK = re.compile(r"/books/([0-9]{1,3})/")
REACHABLE = frozenset(ROUTES.values()) | {"book"}
SIDE_EFFECTS = frozenset({"renew"})
READER = ("reader", "reading-room-7")

_BASE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="wz-state" content="{{ state }}"><title>{{ title }}</title></head><body>
<nav><a href="/">Home</a> <a href="/books">Catalogue</a>
{% if user.is_authenticated %}<span>Signed in as {{ user.username }}</span> <a href="/shelf/">Shelf</a>
<form method="post" action="/accounts/logout/">{% csrf_token %}<button>Sign out</button></form>
{% else %}<a href="/accounts/login/">Sign in</a> <a href="/accounts/register/">Join</a>{% endif %}</nav>
{% for message in messages %}<p class="message">{{ message }}</p>{% endfor %}
<h1>{{ title }}</h1>{% block body %}{{ body }}{% endblock %}</body></html>"""
_FORM = """{% extends "base.html" %}{% block body %}<form method="post">{% csrf_token %}{{ form.as_p }}
<button>{{ button }}</button></form>{% endblock %}"""


def route(path):
    if BOOK.fullmatch(path):
        return "book"
    return ROUTES.get(path)


def _signed_in(name, body):
    return name in {"shelf", "renew"}


ROUTE_TABLE = Routes(route, REACHABLE, SIDE_EFFECTS, _signed_in)

_configured = threading.Lock()
_state = {}


def _configure(directory):
    from django.conf import settings
    import django

    settings.configure(
        DEBUG=False,
        ALLOWED_HOSTS=["127.0.0.1", "localhost"],
        SECRET_KEY=secrets.token_hex(32),
        ROOT_URLCONF=__name__,
        INSTALLED_APPS=["django.contrib.auth", "django.contrib.contenttypes", "django.contrib.sessions",
                        "django.contrib.messages"],
        MIDDLEWARE=[
            "django.contrib.sessions.middleware.SessionMiddleware",
            "django.middleware.common.CommonMiddleware",
            "django.middleware.csrf.CsrfViewMiddleware",
            "django.contrib.auth.middleware.AuthenticationMiddleware",
            "django.contrib.messages.middleware.MessageMiddleware",
            "django.middleware.http.ConditionalGetMiddleware",
            __name__ + ".visitor_middleware",
        ],
        DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": str(directory / "library.sqlite3"),
                               "OPTIONS": {"timeout": 20}}},
        TEMPLATES=[{
            "BACKEND": "django.template.backends.django.DjangoTemplates",
            "OPTIONS": {
                "loaders": [("django.template.loaders.locmem.Loader", {"base.html": _BASE, "form.html": _FORM})],
                "context_processors": ["django.template.context_processors.request",
                                       "django.contrib.auth.context_processors.auth",
                                       "django.contrib.messages.context_processors.messages"],
            },
        }],
        LOGIN_URL="/accounts/login/",
        LOGIN_REDIRECT_URL="/shelf/",
        LOGOUT_REDIRECT_URL="/",
        PASSWORD_HASHERS=["django.contrib.auth.hashers.MD5PasswordHasher"],
        AUTH_PASSWORD_VALIDATORS=[],
        USE_TZ=True,
        DEFAULT_AUTO_FIELD="django.db.models.AutoField",
        LOGGING_CONFIG=None,
    )
    django.setup()
    # Django logs each refused form; the ledger records them.
    quiet = logging.getLogger("django")
    quiet.addHandler(logging.NullHandler())
    quiet.propagate = False


def visitor_middleware(get_response):
    """Name the visitor for the ledger, from a number kept in the session."""

    def middleware(request):
        if "visitor" not in request.session:
            with _state["lock"]:
                request.session["visitor"] = str(next(_state["visitors"]))
        request.environ[VISITOR] = request.session["visitor"]
        return get_response(request)

    return middleware


def _ledger():
    return _state["ledger"]


def _page(request, state, title, body="", status=200):
    from django.shortcuts import render
    from django.utils.safestring import mark_safe

    return render(request, "base.html", {"state": state, "title": title, "body": mark_safe(body)}, status=status)


def _auth_state(request):
    key = "auth:" + request.session["visitor"]
    return f"{key}={_ledger().version(key)}"


def home(request):
    links = "".join(f'<li><a href="{p}">{p}</a></li>' for p in (
        "/about/", "/books", "/books/?page=2", "/news/", "/shelf/", "/accounts/register/"))
    return _page(request, _auth_state(request), "Library", f"<ul>{links}</ul>")


def about(request):
    response = _page(request, "about=0", "About")
    response["Cache-Control"] = "public, max-age=300"
    return response


def catalogue(request):
    from django.core.paginator import Paginator

    page = Paginator(range(BOOKS), PAGE_SIZE).get_page(request.GET.get("page"))
    items = "".join(f'<li><a href="/books/{i}/">Book {i}</a></li>' for i in page)
    pages = " ".join(f'<a href="/books/?page={n}">{n}</a>' for n in page.paginator.page_range)
    return _page(request, "catalogue=0", f"Catalogue page {page.number}", f"<ul>{items}</ul><p>{pages}</p>")


def book(request, number):
    from django.http import Http404
    from django.middleware.csrf import get_token

    if number >= BOOKS:
        raise Http404
    if request.user.is_authenticated:
        body = (f'<form method="post" action="/books/{number}/borrow/">'
                f'<input type="hidden" name="csrfmiddlewaretoken" value="{get_token(request)}">'
                "<button>Borrow</button></form>")
    else:
        body = f'<a href="/accounts/login/?next=/books/{number}/">Sign in to borrow</a>'
    return _page(request, _auth_state(request), f"Book {number}", body)


def news(request):
    turn = _ledger().version("rotating")
    return _page(request, f"rotating={turn}", "News", f'<a href="/books/{turn % BOOKS}/">Book of the moment</a>')


def _shelf_key(request):
    return "shelf:" + request.session["visitor"]


def _changed_shelf(request):
    _ledger().change(_shelf_key(request))


def shelf(request):
    from django.middleware.csrf import get_token

    with _state["lock"]:
        loans = sorted(_state["loans"].get(request.user.username, ()))
    token = get_token(request)
    returns = "".join(
        f'<li>Book {n} <form method="post" action="/books/{n}/return/">'
        f'<input type="hidden" name="csrfmiddlewaretoken" value="{token}"><button>Return</button></form></li>'
        for n in loans)
    key = _shelf_key(request)
    return _page(request, f"{key}={_ledger().version(key)}", "Shelf",
                 f"<p>{len(loans)} books</p><ul>{returns}</ul><a href=\"/shelf/renew/\">Renew all</a>")


def renew(request):
    with _state["lock"]:
        if _state["loans"].get(request.user.username):
            _changed_shelf(request)
    key = _shelf_key(request)
    return _page(request, f"{key}={_ledger().version(key)}", "Renewed", '<a href="/shelf/">Shelf</a>')


def borrow(request, number):
    from django.contrib import messages
    from django.shortcuts import redirect

    if number >= BOOKS:
        return redirect("/books/")
    with _state["lock"]:
        _state["loans"].setdefault(request.user.username, set()).add(number)
        _changed_shelf(request)
    messages.success(request, f"You borrowed book {number}.")
    return redirect("/shelf/")


def give_back(request, number):
    from django.shortcuts import redirect

    with _state["lock"]:
        loans = _state["loans"].get(request.user.username, set())
        if number in loans:
            loans.discard(number)
            _changed_shelf(request)
    return redirect("/shelf/")


def register(request):
    from django.contrib.auth import login
    from django.contrib.auth.forms import UserCreationForm
    from django.shortcuts import redirect, render

    form = UserCreationForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        login(request, form.save())
        return redirect("/shelf/")
    return render(request, "form.html", {"state": "register=0", "title": "Join", "form": form,
                                         "button": "Join"})


def _signals():
    from django.contrib.auth.signals import user_logged_in, user_logged_out

    def changed(sender, request, **kwargs):
        if request is not None and "visitor" in getattr(request, "session", {}):
            _ledger().change("auth:" + request.session["visitor"])
            _ledger().change(_shelf_key(request))

    # Signing out empties the session, so note the visitor before it does.
    user_logged_in.connect(changed, weak=False)
    user_logged_out.connect(changed, weak=False)


def _urls():
    from django.contrib.auth import views
    from django.contrib.auth.decorators import login_required
    from django.urls import path
    from django.views.decorators.http import require_POST

    class Login(views.LoginView):
        template_name = "form.html"
        extra_context = {"state": "login=0", "title": "Sign in", "button": "Sign in"}

    return [
        path("", home), path("about/", about), path("books/", catalogue), path("books/<int:number>/", book),
        path("books/<int:number>/borrow/", require_POST(login_required(borrow))),
        path("books/<int:number>/return/", require_POST(login_required(give_back))),
        path("news/", news), path("shelf/", login_required(shelf)), path("shelf/renew/", login_required(renew)),
        path("accounts/login/", Login.as_view()), path("accounts/logout/", views.LogoutView.as_view()),
        path("accounts/register/", register),
    ]


def __getattr__(name):
    # Django reads the URL patterns once it is configured.
    if name == "urlpatterns":
        return _state["urls"]
    raise AttributeError(name)


@contextmanager
def django_site(rotate=8.0):
    """Run the library on loopback with one signed-up reader, ``READER``."""
    with _configured:
        if "directory" not in _state:
            directory = TemporaryDirectory()
            _state["directory"] = directory
            _configure(Path(directory.name))
            _state["urls"] = _urls()
            _signals()
            _state["lock"] = threading.Lock()
    from django.contrib.auth.models import User
    from django.core.management import call_command
    from django.core.servers.basehttp import ThreadedWSGIServer, WSGIRequestHandler
    from django.core.wsgi import get_wsgi_application

    call_command("migrate", verbosity=0, interactive=False)
    call_command("flush", verbosity=0, interactive=False)
    User.objects.create_user(READER[0], password=READER[1])
    ledger = Ledger(rotate)
    _state.update(ledger=ledger, loans={}, visitors=itertools.count(1))

    class Quiet(WSGIRequestHandler):
        def log_message(self, *args):
            pass

    server = ThreadedWSGIServer(("127.0.0.1", 0), Quiet, allow_reuse_address=True)
    server.set_app(Recording(get_wsgi_application(), ledger))
    server.daemon_threads = True
    with serving(server) as base:
        yield Site(base, ledger, ROUTE_TABLE, {"reader": READER})
