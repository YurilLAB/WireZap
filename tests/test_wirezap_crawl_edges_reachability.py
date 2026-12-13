"""Check the editions' oracle independently of the reference crawler in test_wirezap_museum_editions.

This crawler parses pages with lxml (libxml2's HTML parser, not html.parser), names the mechanism behind every
URL it follows, and checks that:

* each eligible page is reached, by the mechanism its route names;
* no mechanism, however eager, leads to a control page, and no response names one;
* the page found by reading prose is named only in a sentence, never in a link or attribute;
* each script a mechanism relies on is allowed by its page's Content-Security-Policy, recomputing the hashes
  from the parsed script text, and fetches, frames and forms stay within what the policy allows;
* how many steps from the entrance each page is, against the Traditional Spider's default depth of 5.

It skips where lxml is not installed.
"""

import base64
from collections import deque
import hashlib
import json
import re
import unittest
from urllib.parse import urlencode, urljoin, urlsplit
import xml.etree.ElementTree as ElementTree

from fixture_wirezap_museum_editions import EDITIONS, MEMBER, SIGN_OUT, controls, edition_site, eligible, trap_family
from test_wirezap_crawl_edges_routes import send

try:
    import lxml.etree
    import lxml.html
except ImportError:  # pragma: no cover - depends on the machine
    lxml = None

# The route's found_by label, and the mechanisms that count as it.
LABELS = {
    "link": {"link"}, "hidden link": {"hidden link"}, "details": {"details link"}, "button": {"click script"},
    "button fetch": {"click fetch"}, "loaded list": {"json"}, "delayed script": {"timer script"},
    "comment": {"comment"}, "redirect": {"redirect"}, "refresh": {"refresh"}, "frame": {"frame"},
    "form": {"get form"}, "search result": {"link from search"}, "pagination": {"rel link", "link from page 2"},
    "feed": {"feed"}, "robots.txt": {"robots"}, "sitemap": {"sitemap"}, "well-known": {"well-known"},
    "prose": {"prose"},
    "multi-step form": {"get form", "link after form"}, "single-use token form": {"post form"},
    "client route": {"client route"}, "image": {"image"}, "image map": {"image map"}, "srcset": {"srcset"},
    "stylesheet": {"stylesheet"}, "css url": {"css url"}, "link header": {"link header"},
    "refresh header": {"refresh header"}, "redirect chain": {"redirect"},
}
# The Traditional Spider's default maximum depth (Automation Framework spider job, maxDepth default 5).
SPIDER_MAX_DEPTH = 5


def fields(head):
    return [tuple(part.strip() for part in line.split(":", 1)) for line in head.split("\r\n")[1:] if ":" in line]


def field(head, name):
    return [value for key, value in fields(head) if key.lower() == name.lower()]


def csp_sources(policy, directive):
    for part in policy.split(";"):
        words = part.split()
        if words and words[0] == directive:
            return words[1:]
    return None


def digest(text):
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() + "'"


class MechanismCrawler:
    def __init__(self, test, site, cookie=None, trap_depth=3):
        self.test, self.site, self.cookie, self.trap_depth = test, site, cookie, trap_depth
        self.by_base = {base: origin for origin, base in site.origins.items()}
        self.found = {}      # route name -> set of mechanisms that led to it
        self.reached = set()  # routes answered with 200
        self.depth = {}      # route name -> fewest steps from the entrance
        self.bodies = []     # (url, media type, body) of every response
        self.outside = set()

    def target(self, url):
        parts = urlsplit(url)
        origin = self.by_base.get(f"{parts.scheme}://{parts.netloc}")
        return origin, (parts.path or "/") + (f"?{parts.query}" if parts.query else "")

    def crawl(self):
        queue = deque([(self.site.base + "/", 0, "entrance", None)])
        if self.site.edition == "expanded":
            queue.append((self.site.base + "/robots.txt", 1, "well-known", None))
        seen = set()
        while queue:
            url, steps, mechanism, source = queue.popleft()
            url = url.partition("#")[0]
            origin, target = self.target(url)
            if urlsplit(url).scheme not in ("http", "https"):
                continue
            if origin in (None, "ferry"):
                self.outside.add(url)
                continue
            route = self.site.routes.get((origin, target))
            if route is not None:
                self.found.setdefault(route, set()).add(mechanism)
                self.depth[route] = min(self.depth.get(route, steps), steps)
            if url in seen or (self.cookie and target.startswith(SIGN_OUT)):
                continue
            family = trap_family(self.site.edition, origin, target)
            if family is not None and steps > self.trap_depth:
                continue
            seen.add(url)
            status, head, body = send(self.site, origin, target,
                                      headers=(f"Cookie: {self.cookie}",) if self.cookie else ())
            media = (field(head, "Content-Type") or [""])[0]
            self.bodies.append((url, media, body))
            page = route if status == 200 else None
            if page is not None:
                self.reached.add(page)
            for link, how in self.links(url, status, head, media, body, page):
                queue.append((urljoin(url, link.strip()), steps + 1, how, page))

    def links(self, url, status, head, media, body, page):
        if status in (301, 302, 303, 307, 308):
            yield field(head, "Location")[0], "redirect"
            return
        if status != 200:
            return
        for value in field(head, "Link"):
            yield value.partition(">")[0].lstrip("<"), "link header"
        for value in field(head, "Refresh"):
            yield value.partition("url=")[2], "refresh header"
        if media.startswith("text/html"):
            yield from self.html_links(url, head, body.decode("utf-8"), page)
        elif media.startswith("text/plain"):
            for line in body.decode().splitlines():
                name, _, value = line.partition(":")
                if name.strip().lower() in ("disallow", "allow", "sitemap") and value.strip():
                    yield value.strip(), "robots"
        elif media == "application/rss+xml":
            for item in ElementTree.fromstring(body).iter("item"):
                yield item.findtext("link"), "feed"
        elif media == "application/xml":
            space = "{http://www.sitemaps.org/schemas/sitemap/0.9}"
            for location in ElementTree.fromstring(body).iter(space + "loc"):
                # A sitemap may list only URLs on its own host (sitemaps.org protocol).
                self.test.assertEqual(urlsplit(location.text).netloc, urlsplit(url).netloc)
                yield location.text, "sitemap"
        elif media == "application/json":
            for item in json.loads(body)["activities"]:
                yield item["href"], "json"
        elif media.startswith("text/css"):
            for literal in re.findall(r"""url\(["']?([^"')]+)["']?\)""", body.decode()):
                yield literal, "css url"

    def html_links(self, url, head, text, page):
        document = lxml.html.document_fromstring(text)
        policy = field(head, "Content-Security-Policy")[0]
        allowed_scripts = csp_sources(policy, "script-src") or []
        for style in document.iter("style"):
            self.test.assertIn(digest(style.text), csp_sources(policy, "style-src"))
        for script in document.iter("script"):
            code = script.text or ""
            # The browser runs the script only if its hash, from the parsed text, is in script-src.
            self.test.assertIn(digest(code), allowed_scripts, url)
            clicked = "addEventListener('click'" in code
            for literal in re.findall(r"\.href = '([^']+)'", code):
                if "history.pushState" in code:
                    yield literal, "client route"
                    continue
                yield literal, "timer script" if "setTimeout" in code else "click script" if clicked else "script"
            for literal in re.findall(r"fetch\('([^']+)'\)", code):
                self.test.assertEqual(csp_sources(policy, "connect-src"), ["'self'"])
                self.test.assertEqual(urlsplit(urljoin(url, literal)).netloc, urlsplit(url).netloc)
                yield literal, "click fetch" if clicked else "fetch"
        for element, attribute, link, _ in document.iterlinks():
            if element.tag == "a":
                kinds = {"link"}
                if any(a.get("hidden") is not None for a in element.iterancestors()):
                    kinds = {"hidden link"}
                if any(a.tag == "details" for a in element.iterancestors()):
                    kinds = {"details link"}
                if element.get("rel") in ("next", "prev"):
                    kinds.add("rel link")
                if page == "search":
                    kinds.add("link from search")
                if page == "news-page-2":
                    kinds.add("link from page 2")
                if page == "ticket-confirm":
                    kinds.add("link after form")
                for kind in kinds:
                    yield link, kind
            elif element.tag == "area":
                self.test.assertTrue(document.xpath("//img[@usemap='#%s']" % element.getparent().get("name")))
                yield link, "image map"
            elif element.tag == "img" and attribute == "src":
                self.test.assertIn("'self'", csp_sources(policy, "img-src"))
                yield link, "image"
                for candidate in (element.get("srcset") or "").split(","):
                    if candidate.split():
                        yield candidate.split()[0], "srcset"
            elif element.tag == "link" and element.get("rel") == "stylesheet":
                self.test.assertIn("'self'", csp_sources(policy, "style-src"))
                yield link, "stylesheet"
            elif element.tag == "iframe":
                self.test.assertEqual(csp_sources(policy, "frame-src"), ["'self'"])
                framed = send(self.site, *self.target(urljoin(url, link)))[1]
                self.test.assertIn("frame-ancestors 'self'", field(framed, "Content-Security-Policy")[0])
                self.test.assertEqual(field(framed, "X-Frame-Options"), ["SAMEORIGIN"])
                yield link, "frame"
            elif element.tag == "meta":
                yield link, "refresh"
            elif element.tag == "form" and (element.get("method") or "get").lower() == "get":
                self.test.assertEqual(csp_sources(policy, "form-action"), ["'self'"])
                values = {i.get("name"): i.get("value") or "" for i in element.iter("input") if i.get("name")}
                yield link + "?" + urlencode(values), "get form"
            elif element.tag == "form" and not element.xpath(".//input[@type='password']"):
                # A form that posts, sent at once with the token its page just gave.
                self.test.assertEqual(csp_sources(policy, "form-action"), ["'self'"])
                values = {i.get("name"): i.get("value") or "" for i in element.iter("input") if i.get("name")}
                origin, target = self.target(urljoin(url, link))
                status, head, body = send(self.site, origin, target, method="POST", body=urlencode(values).encode(),
                                          headers=("Content-Type: application/x-www-form-urlencoded",))
                media = (field(head, "Content-Type") or [""])[0]
                self.bodies.append((url, media, body))
                for after, _ in self.links(url, status, head, media, body, None):
                    yield after, "post form"
        for comment in document.iter(lxml.etree.Comment):
            for link in lxml.html.fragment_fromstring(comment.text, create_parent="div").iterlinks():
                yield link[2], "comment"
        # A path written in the page's text, without the punctuation that ends its sentence.
        for node in document.iter():
            if node.tag in ("script", "style") or not isinstance(node.tag, str):
                continue
            for text in (node.text, node.tail):
                for path in re.findall(r"(?<![\w:/])/[\w./-]+", text or ""):
                    yield path.rstrip(".,;:!?"), "prose"


@unittest.skipIf(lxml is None, "lxml is not installed")
class IndependentReachabilityTest(unittest.TestCase):
    def sign_in(self, site):
        status, head, body = send(site, "museum", "/friends/sign-in")
        csrf = field(head, "Set-Cookie")[0].partition(";")[0]
        document = lxml.html.document_fromstring(body)
        form = {i.get("name"): i.get("value") or "" for i in document.iter("input")}
        form.update(MEMBER)
        status, head, _ = send(site, "museum", "/friends/sign-in", method="POST", body=urlencode(form).encode(),
                               headers=(f"Cookie: {csrf}", "Content-Type: application/x-www-form-urlencoded"))
        self.assertEqual(status, 303)
        return field(head, "Set-Cookie")[0].partition(";")[0]

    def crawl(self, edition, signed_in=False):
        with edition_site(edition, named_hosts=True) as site:
            crawler = MechanismCrawler(self, site, self.sign_in(site) if signed_in else None)
            crawler.crawl()
            crawler.arrivals = site.arrivals()
            crawler.site = site
        return crawler

    def test_each_eligible_page_is_reached_by_the_mechanism_its_route_names(self):
        for edition in EDITIONS:
            for signed_in in ((False, True) if edition == "members" else (False,)):
                with self.subTest(edition=edition, signed_in=signed_in):
                    crawler = self.crawl(edition, signed_in)
                    self.assertEqual(crawler.reached, eligible(edition, signed_in))
                    for route in EDITIONS[edition]:
                        if route.name in eligible(edition, signed_in) and route.name != "home":
                            self.assertTrue(LABELS[route.found_by] & crawler.found[route.name],
                                            (route.name, route.found_by, crawler.found[route.name]))

    def test_no_mechanism_leads_to_a_control_and_no_response_names_one(self):
        for edition in EDITIONS:
            with self.subTest(edition=edition):
                crawler = self.crawl(edition, edition == "members")
                self.assertTrue(controls(edition).isdisjoint(crawler.found))
                self.assertTrue(controls(edition).isdisjoint(
                    {crawler.site.routes.get((o, a.path)) for o, a in crawler.arrivals}))
                paths = {r.path for r in EDITIONS[edition] if r.control}
                for url, media, body in crawler.bodies:
                    text = body.decode("utf-8", "replace")
                    self.assertEqual([path for path in paths if path in text], [], url)
                    # Every token a forgiving reader might pull out of any response, resolved, names no control.
                    for token in re.findall(r"""(?:https?:)?/[^\s"'<>()]*""", text):
                        origin, target = crawler.target(urljoin(url, token))
                        self.assertNotIn(crawler.site.routes.get((origin, target)), controls(edition), token)

    def test_the_prose_page_is_named_only_in_a_sentence(self):
        crawler = self.crawl("traps")
        self.assertEqual(crawler.found["old-catalogue"], {"prose"})
        path = "/exhibitions/1998-catalogue"
        mentions = []
        for url, media, body in crawler.bodies:
            text = body.decode("utf-8", "replace")
            if path not in text or url.endswith(path):
                continue
            document = lxml.html.document_fromstring(text)
            mentions += [(n.tag, dict(n.attrib)) for n in document.iter() if path in (n.text or "") + (n.tail or "")
                         or any(path in value for value in n.attrib.values())]
            self.assertIn(path + ".", text)
        self.assertEqual(mentions, [("p", {})])

    def test_depth_from_the_entrance(self):
        crawler = self.crawl("expanded")
        deep = {name: steps for name, steps in crawler.depth.items() if steps > SPIDER_MAX_DEPTH}
        # The PDF record lies one step past the Traditional Spider's default depth: no default crawl can reach it.
        self.assertEqual(deep, {"harbour-bell-record": 6})
        self.assertEqual(max(self.crawl("classic").depth.values()), 4)
        maze = self.crawl("maze").depth
        # The redirect chain and the second ticket step end exactly at the default depth, not past it.
        self.assertEqual({name: maze[name] for name in ("directions", "what-to-bring", "volunteer")},
                         {"directions": 5, "what-to-bring": 5, "volunteer": 3})
        self.assertLessEqual(max(maze.values()), SPIDER_MAX_DEPTH)


if __name__ == "__main__":
    unittest.main()
