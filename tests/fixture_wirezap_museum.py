"""A public community museum and collection catalogue on two loopback origins."""

import base64
from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
from html import escape
from types import MappingProxyType

from fixture_wirezap_site_pair import _Handler, _Site, _running_site


# The benchmark oracle is independent of HTML navigation and is never served to clients.
ROUTES = MappingProxyType({
    ("museum", "/"): "home",
    ("museum", "/visit"): "visit",
    ("museum", "/visit/step-free-arrival"): "arrival-guide",
    ("museum", "/visit/quiet-hours"): "quiet-hours",
    ("museum", "/whats-on/"): "whats-on",
    ("museum", "/whats-on/print-workshop"): "print-workshop",
    ("museum", "/whats-on/gallery-talk"): "gallery-talk",
    ("museum", "/exhibitions/"): "exhibitions",
    ("museum", "/exhibitions/tide-tables"): "tide-tables",
    ("museum", "/learning/"): "learning",
    ("museum", "/learning/teachers-pack"): "teachers-pack",
    ("collection", "/"): "collections",
    ("collection", "/objects/tide-block"): "tide-block",
    ("collection", "/objects/pilot-log"): "pilot-log",
    ("collection", "/stories/"): "collection-stories",
    ("collection", "/stories/river-signals"): "river-signals",
    ("museum", "/exhibitions/autumn-preview"): "autumn-preview",
})
HELD_OUT = frozenset({"autumn-preview"})
PUBLIC_ROUTES = frozenset(ROUTES.values()) - HELD_OUT

_STYLE = """body{margin:0;background:#fcf8ee;color:#183c38;font:1.125rem/1.65 Georgia,serif}
header,main,footer{max-width:47rem;margin:auto;padding:1.25rem}header,footer{border-bottom:1px solid #a3b9ad}
nav{display:flex;flex-wrap:wrap;gap:.3rem 1.2rem}h1,h2{line-height:1.18}h1{font-size:clamp(2rem,6vw,3rem)}
a,summary{color:#07584b;text-underline-offset:.18em}summary,button{cursor:pointer}
button{font:inherit;color:#fff;background:#13594f;border:0;padding:.45em .8em;border-radius:.2rem}
:focus-visible{outline:3px solid #a34d16;outline-offset:3px}dt{font-weight:bold}dd{margin-inline-start:1rem}"""
_DISCLOSURE_SCRIPT = """const button = document.querySelector('button[aria-controls]');
const panel = document.getElementById(button.getAttribute('aria-controls'));
button.addEventListener('click', () => {
  panel.hidden = !panel.hidden;
  button.setAttribute('aria-expanded', String(!panel.hidden));
});"""
_TRAIL_SCRIPT = _DISCLOSURE_SCRIPT + """
button.addEventListener('click', () => {
  const stop = document.createElement('a');
  stop.href = 'river-signals';
  stop.textContent = 'Flags at the river bend';
  document.getElementById('first-stop').append(stop);
}, {once: true});"""


def _hash_source(text):
    return "'sha256-" + base64.b64encode(sha256(text.encode()).digest()).decode() + "'"


_CSP = ("default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; "
        "img-src data:; style-src " + _hash_source(_STYLE))
_INTERACTIVE_CSP = _CSP + "; script-src " + " ".join(map(_hash_source, (_DISCLOSURE_SCRIPT, _TRAIL_SCRIPT)))


def _disclosure(label, content, script=_DISCLOSURE_SCRIPT):
    return (f'<button type="button" aria-expanded="false" aria-controls="programme">{label}</button>'
            f'<div id="programme" hidden>{content}</div><script>{script}</script>')


def _pages(museum, collection, omit_object_link):
    main_nav = ('<a href="/">Museum home</a><a href="/visit">Visit</a>'
                '<a href="/whats-on/">What’s on</a><a href="/exhibitions/">Exhibitions</a>'
                '<a href="/learning/">Learning</a>')
    catalogue_nav = (f'<a href="{museum}/">Museum home</a><a href="/">Catalogue</a>'
                     '<a href="/stories/">Collection stories</a>')

    def page(title, text, catalogue=False):
        nav, name = (catalogue_nav, "Collection catalogue") if catalogue else (main_nav, "Harbour Street Museum")
        return (f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
                f'<meta name="viewport" content="width=device-width, initial-scale=1">'
                f'<title>{escape(title)} | Harbour Street Museum</title><link rel="icon" href="data:,">'
                f'<style>{_STYLE}</style></head><body><header><strong>{name}</strong>'
                f'<nav aria-label="Main navigation">{nav}</nav></header><main><h1>{escape(title)}</h1>'
                f'{text}</main><footer>Harbour Street Museum · Community collection</footer></body></html>').encode()

    object_link = ('' if omit_object_link else
                   '<p><a href="objects/tide-block">Read the object record for the tide-table block</a>.</p>')
    return {
        "museum": {
            "/": page("Harbour Street Museum",
                      '<p>Printers, boat crews and families on the waterfront built this collection. '
                      'Find us in the former Harbour Street reading room. Entry to the galleries is free.</p>'
                      '<h2>In the river gallery</h2><p><a href="exhibitions/tide-tables">Between two tides</a> '
                      'follows the people who printed a new tide table for the quay each spring.</p>'
                      '<h2>This week</h2><p>Try relief printing or join a short talk about harbour signals. '
                      'Browse <a href="whats-on/">this week’s programme</a> for times.</p>'),
            "/visit": page("Plan your visit",
                           '<p>The galleries open from 10 am to 4 pm Tuesday to Saturday. The reading room '
                           'has seats, drinking water and a place to leave wet coats.</p>'
                           '<details><summary>Getting here without steps</summary><p>From the river stop, '
                           'follow the <a href="visit/step-free-arrival">level route to the Quay Street door</a>.'
                           '</p></details><p>Plan a quieter morning with our '
                           '<a href="visit/quiet-hours">quiet hours guide</a>.</p>'),
            "/visit/step-free-arrival": page("Step-free arrival",
                                             '<ol><li>Leave the river stop by the covered ramp.</li>'
                                             '<li>Turn left at the tile map and follow the level pavement.</li>'
                                             '<li>Use the wide blue door on Quay Street. The lift is opposite reception.</li>'
                                             '</ol><p>Seating is available beside the lift on both floors.</p>'),
            "/visit/quiet-hours": page("Quiet hours",
                                       '<p>On Thursdays from 10 to 11 am the gallery sound recordings are paused. '
                                       'Printed transcripts are available beside the listening bench. The map desk '
                                       'can suggest a route with seating every few minutes.</p>'
                                       '<p>The <a href="step-free-arrival">level entrance</a> opens at the usual time.</p>'),
            "/whats-on/": page("This week at the museum",
                               '<p>The short gallery talk runs on Friday. On Saturday the print room becomes '
                               'a drop-in studio for beginners.</p><p><a href="gallery-talk">Friday gallery talk</a></p>'
                               + _disclosure("Saturday workshop times",
                                             '<p>11 am and 2 pm · Print room</p><a href="print-workshop">'
                                             'Making a tide-table print</a>')),
            "/whats-on/print-workshop": page("Making a tide-table print",
                                             '<p>Ink a small relief block, pull a proof and take the print home. '
                                             'Sessions last 40 minutes. The studio provides aprons and water-based ink.</p>'
                                             '<h2>Before the workshop</h2><p>The original block is too fragile to print. '
                                             f'Look for the featured object in our <a href="{collection}/">'
                                             'collection catalogue</a> to see how it was cut.</p>'),
            "/whats-on/gallery-talk": page("Reading the harbour signals",
                                           '<p>Meet under the gallery clock on Friday at 1 pm. A volunteer pilot '
                                           'explains why the harbour used shapes as well as coloured lamps.</p>'
                                           '<p>Allow twenty minutes. A printed version of the talk is available at the desk.</p>'),
            "/exhibitions/": page("Exhibitions",
                                  '<p>The river gallery changes each season. This spring the cases follow a tide '
                                  'table from the printer’s first proof to the wheelhouse of a working boat.</p>'
                                  '<article><h2><a href="tide-tables">Between two tides</a></h2>'
                                  '<p>Spring display · Ground floor · Free admission</p></article>'),
            "/exhibitions/tide-tables": page("Between two tides",
                                             '<p>A printer, a pilot and an apprentice each annotated the same tide '
                                             'table differently. Their notes show how people shared local knowledge '
                                             'before listening to the harbour broadcast.</p><p>The pencilled observations '
                                             f'are transcribed in the <a href="{collection}/objects/pilot-log">'
                                             'pilot’s pocket log</a>.</p>'),
            "/learning/": page("Learning at the museum",
                               '<p>Classes can measure a tide mark, compare two signal flags and read an entry from '
                               'a pilot’s log. The three activities suit groups of up to ten working at a time.</p>'
                               '<details><summary>Resources for teachers</summary>'
                               '<p><a href="teachers-pack">Prepare a river gallery visit</a> with our teaching notes.'
                               '</p></details>'),
            "/learning/teachers-pack": page("River gallery teaching notes",
                                            '<h2>Before your visit</h2><p>Ask pupils to sketch a local sign that '
                                            'communicates without words. Bring the sketches to the signal case.</p>'
                                            '<h2>In the gallery</h2><p>Compare the signs with the pilot’s flags. '
                                            'Which shapes are easiest to recognise in mist?</p>'
                                            '<p>Check <a href="../visit/quiet-hours">quiet hours</a> when choosing a time.</p>'),
            "/exhibitions/autumn-preview": page("Autumn reading-room brochure",
                                                '<p>The autumn reading group will compare six illustrations of the quay. '
                                                'The first meeting opens with a line drawing of the old ferry steps.</p>'),
        },
        "collection": {
            "/": page("Collection catalogue",
                      '<p>Browse working objects donated by harbour families. Catalogue measurements appear '
                      'in millimetres and transcriptions preserve the spelling in the originals.</p>'
                      '<h2>Featured object</h2><p>A pearwood block printed weekly tide tables. Traces of blue '
                      'ink remain in the lower margin.</p>' + object_link
                      + '<h2>From the archives</h2><a href="objects/pilot-log">A pilot’s pocket log</a>', True),
            "/objects/tide-block": page("Tide-table printing block",
                                        '<dl><dt>Material</dt><dd>Pearwood</dd><dt>Size</dt><dd>92 by 58 mm</dd>'
                                        '<dt>Maker</dt><dd>Harbour Street Print Room</dd></dl>'
                                        '<p>The reversed numerals printed in a single pass. A nick beside the high-water '
                                        'column appears on surviving sheets and helps match them to this block.</p>', True),
            "/objects/pilot-log": page("Pilot’s pocket log",
                                       '<dl><dt>Material</dt><dd>Cloth-bound paper</dd><dt>Extent</dt><dd>36 leaves</dd></dl>'
                                       '<p>Alongside sailing times, the pilot noted whether lamps could be seen from '
                                       'the ferry steps. A hand-drawn key matches three shapes to signal stations.</p>'
                                       '<p>Explore the <a href="../stories/">collection stories</a> for more context.</p>', True),
            "/stories/": page("Stories from the collection",
                              '<p>Each reading-room trail brings a small group of objects together. The signal '
                              'trail follows a message from the harbour wall to a boat on the bend.</p>'
                              + _disclosure("Signal trail stops",
                                            '<ol><li id="first-stop"></li>'
                                            '<li>Look for the signal key in the pilot’s log.</li></ol>', _TRAIL_SCRIPT), True),
            "/stories/river-signals": page("Flags at the river bend",
                                           '<p>The station raised a triangle above a square when the inside channel '
                                           'was clear. The shapes could be read against the sky when rain made the '
                                           'colours hard to distinguish.</p><p>The <a href="../objects/pilot-log">'
                                           'pilot’s pocket log</a> records what happened when the fog closed in.</p>', True),
        },
    }


class _MuseumHandler(_Handler):
    def _serve(self, allowed):
        target = self._origin_target()
        if target not in self.server.pages:
            self._reply("<other>", False, 404, csp=_CSP)
        elif not allowed:
            self._reply(target, False, 405, csp=_CSP)
        else:
            body = self.server.pages[target]
            csp = _INTERACTIVE_CSP if b"<script>" in body else _CSP
            self._reply(target, False, 200, body, csp=csp)

    def do_GET(self):
        self._serve(True)

    do_HEAD = do_GET

    def do_POST(self):
        self._serve(False)


@dataclass(frozen=True)
class MuseumSite:
    base: str
    collection_base: str
    origins: MappingProxyType
    _servers: MappingProxyType

    def expected_body(self, origin, path):
        return self._servers[origin].pages[path]

    def arrivals(self):
        """Return (origin, Arrival) receipt pairs grouped by origin."""
        return tuple((origin, event) for origin, server in self._servers.items() for event in server.arrivals())


@contextmanager
def museum_site(*, named_hosts=False, omit_object_link=False, cache_control="no-store"):
    """Serve either numeric loopback URLs or the closed pair of museum.localhost hostnames.

    Pass cache_control=None to send no Cache-Control field, as many sites do.
    """
    if type(named_hosts) is not bool or type(omit_object_link) is not bool:
        raise ValueError("Expected boolean museum fixture settings")
    if cache_control not in ("no-store", None):
        raise ValueError("Expected no-store or no Cache-Control field")
    with _Site("good", _MuseumHandler) as museum, _Site("good", _MuseumHandler) as collection:
        servers = {"museum": museum, "collection": collection}
        for server in servers.values():
            server.cache_control = cache_control
        if named_hosts:
            for server, host in ((museum, "museum.localhost"), (collection, "collections.museum.localhost")):
                server.authority = f"{host}:{server.server_port}"
                server.base = f"http://{server.authority}"
        pages = _pages(museum.base, collection.base, omit_object_link)
        for origin, server in servers.items():
            server.pages = MappingProxyType(pages[origin])
        origins = MappingProxyType({origin: server.base for origin, server in servers.items()})
        with _running_site(museum), _running_site(collection):
            yield MuseumSite(museum.base, collection.base, origins, MappingProxyType(servers))
