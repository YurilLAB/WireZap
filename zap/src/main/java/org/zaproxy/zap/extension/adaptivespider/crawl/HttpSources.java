/*
 * WireZap and its related class files.
 *
 * WireZap is YurilLAB's fork of ZAP, an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The WireZap Development Team
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.zaproxy.zap.extension.adaptivespider.crawl;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import net.sf.json.JSON;
import net.sf.json.JSONArray;
import net.sf.json.JSONException;
import net.sf.json.JSONObject;
import net.sf.json.JSONSerializer;

/** The HTTP analysis and API discovery sources of version 1. */
public final class HttpSources {

    private static final int MAX_SITEMAP_ENTRIES = 1000;
    private static final int MAX_OPENAPI_OPERATIONS = 500;

    /** The most query parameters one operation's request carries. */
    static final int MAX_OPENAPI_QUERY_PARAMETERS = 50;

    /** The operations recorded with their body, for someone to authorise: never sent here. */
    private static final Set<String> RECORDED_METHODS = Set.of("POST", "PUT", "PATCH", "DELETE");

    private static final Pattern COMMENT_URL =
            Pattern.compile(
                    "(?i)(?:https?://[^\\s\"'<>]+|(?<![\\w/<])/[A-Za-z0-9_\\-.~%/]+(?:\\?[^\\s\"'<>]*)?)");
    private static final int MAX_LOC_LENGTH = 2048;

    /** A gzipped sitemap is inflated up to this many bytes, never more (untrusted input). */
    static final int MAX_GUNZIPPED_SITEMAP_BYTES = 10 * 1024 * 1024;

    /**
     * A path in page text under a Unix file system root that is almost never a web route (/etc/,
     * /usr/, /var/lib/ ...): the server naming its own files, not a page.
     */
    private static final Pattern SERVER_PATH =
            Pattern.compile(
                    "/(?:etc|usr|var|bin|sbin|lib|lib32|lib64|opt|proc|tmp)/",
                    Pattern.CASE_INSENSITIVE);

    private static final int MAX_PROSE_PATHS = 50;
    private static final int MAX_ROBOTS_LINES = 10_000;
    private static final int MAX_JSON_CHARS = 2_000_000;

    /** Markup left in a comment: href and src values, relative ones included. */
    private static final Pattern COMMENT_ATTRIBUTE =
            Pattern.compile("(?i)\\b(?:href|src|action)\\s*+=\\s*+[\"']([^\"'<>\\s]{1,2048})[\"']");

    private HttpSources() {}

    /** All version 1 sources, in the order they run. */
    public static List<DiscoverySource> defaults() {
        return defaults(JsCalls.shared());
    }

    /**
     * All version 1 sources, with {@code wirezap-js-calls} for the requests scripts build, or
     * without it ({@code null}).
     */
    static List<DiscoverySource> defaults(JsCalls analyser) {
        ScriptCalls calls = analyser == null ? null : new ScriptCalls(analyser);
        List<DiscoverySource> sources = new ArrayList<>();
        sources.add(new Html(calls));
        sources.add(new Headers());
        sources.add(new Js(calls));
        sources.add(new Robots());
        sources.add(new Sitemap());
        sources.add(new Feed());
        sources.add(new OpenApi());
        sources.add(new JsonLinks());
        // Last: a gallery's images must not take the page's lead budget from its links.
        sources.add(new Embeds());
        return sources;
    }

    /**
     * The deepest nesting json-lib is given. Its time grows with the cube of the depth (a second at
     * 500 levels) and near 1,000 it overflows the stack.
     */
    static final int MAX_LENIENT_DEPTH = 128;

    /**
     * The most characters json-lib may copy for a document it reads in place of the spider's own
     * reader. It copies the rest of the text for every object and array it meets: 2 MB of small
     * objects took it more than half a minute, twice for each answer.
     */
    static final long MAX_LENIENT_COST = 4_000_000_000L;

    /** A document without the byte order mark and the blanks a server may put around it. */
    static String jsonText(String body) {
        int start = 0;
        int end = body.length();
        while (start < end
                && (body.charAt(start) == '\uFEFF' || Character.isWhitespace(body.charAt(start)))) {
            start++;
        }
        while (end > start && Character.isWhitespace(body.charAt(end - 1))) {
            end--;
        }
        return body.substring(start, end);
    }

    /**
     * A JSON object or array read by the spider's own reader: in one pass whatever its size, and
     * with every string left a string.
     *
     * @return a {@link Map} or a {@link List}, or {@code null} if the text is not strict JSON, is
     *     nested deeper than that reader goes, or is a single value.
     */
    static Object strictJson(String body) {
        try {
            Object value = Json.parse(jsonText(body));
            return value instanceof Map || value instanceof List ? value : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /**
     * json-lib's reading of a document, for what is not strict JSON (names without quotes, single
     * quotes) and for the code that works on its objects. The document is first freed of a byte
     * order mark and of blanks, which json-lib refuses, and measured in one pass.
     *
     * @param bounded whether a document that would take json-lib too long is refused.
     * @throws JSONException if the text is not JSON, is nested too deep, or (bounded) is too long.
     */
    static JSON lenientJson(String body, boolean bounded) {
        String text = jsonText(body);
        int depth = 0;
        int deepest = 0;
        long containers = 0;
        char quote = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (quote != 0) {
                if (c == '\\') {
                    i++;
                } else if (c == quote) {
                    quote = 0;
                }
            } else if (c == '"' || c == '\'') {
                quote = c;
            } else if (c == '{' || c == '[') {
                containers++;
                deepest = Math.max(deepest, ++depth);
            } else if (c == '}' || c == ']') {
                depth--;
            }
        }
        if (deepest > MAX_LENIENT_DEPTH) {
            throw new JSONException("nested too deep");
        }
        if (bounded && containers * text.length() > MAX_LENIENT_COST) {
            throw new JSONException("too long to read");
        }
        try {
            return JSONSerializer.toJSON(text);
        } catch (StackOverflowError e) {
            throw new JSONException("nested too deep");
        }
    }

    /**
     * The keys of a JSON object, sorted: one of json-lib's (it returns a raw set) or one the
     * spider's own reader made.
     */
    static List<String> sortedKeys(Map<?, ?> o) {
        List<String> keys = new ArrayList<>();
        for (Object k : o.keySet()) {
            keys.add(String.valueOf(k));
        }
        keys.sort(null);
        return keys;
    }

    /** Links, forms, frames, scripts, meta refresh, comments and inline scripts of HTML pages. */
    static final class Html implements DiscoverySource {
        private final ScriptCalls calls;

        Html() {
            this(null);
        }

        Html(ScriptCalls calls) {
            this.calls = calls;
        }

        @Override
        public String getName() {
            return "html";
        }

        @Override
        public boolean accepts(Page page) {
            return page.getHtml() != null;
        }

        @Override
        public void discover(Page page, Sink sink) {
            HtmlPage html = page.getHtml();
            CanonicalUrl base = base(page);
            for (HtmlPage.Link link : html.getLinks()) {
                sink.link(base, link.href(), Lead.SOURCE_LINK, link.text(), link.labels());
            }
            for (String src : html.getFrameSrcs()) {
                sink.link(base, src, Lead.SOURCE_LINK, "", "");
            }
            if (html.getMetaRefresh() != null) {
                sink.link(base, html.getMetaRefresh(), Lead.SOURCE_LINK, "", "");
            }
            for (String src : html.getScriptSrcs()) {
                sink.link(base, src, Lead.SOURCE_JS, "", "");
            }
            for (HtmlPage.PageForm form : html.getForms()) {
                sink.form(base, form.form(), Lead.SOURCE_FORM);
            }
            boolean longComment = false;
            for (String comment : html.getComments()) {
                if (comment.length() > 65_536) {
                    comment = comment.substring(0, 65_536);
                    longComment = true;
                }
                // Markup commented out (<a href="winter-lights">) names relative links too.
                Matcher a = COMMENT_ATTRIBUTE.matcher(comment);
                while (a.find()) {
                    sink.link(base, a.group(1), Lead.SOURCE_LINK, "", "comment");
                }
                Matcher m = COMMENT_URL.matcher(comment);
                while (m.find()) {
                    sink.link(base, m.group(), Lead.SOURCE_LINK, "", "comment");
                }
            }
            // A path named in the prose ("used to live at /exhibitions/1998-catalogue.").
            String text = html.getText();
            if (text.length() > 262_144) {
                text = text.substring(0, 262_144);
            }
            if (longComment) {
                sink.gap("cap", page.getUrl().getRequestUrl(), "comment over 64 KB cut");
            }
            Matcher t = COMMENT_URL.matcher(text);
            int named = 0;
            while (t.find()) {
                // Trailing punctuation off with a loop: a regex is quadratic on a run of dots.
                int end = t.end();
                while (end > t.start() && ".,;:!?)".indexOf(text.charAt(end - 1)) >= 0) {
                    end--;
                }
                if (end - t.start() < 3 || end - t.start() > MAX_LOC_LENGTH) {
                    continue;
                }
                String ref = text.substring(t.start(), end);
                if (SERVER_PATH.matcher(ref).lookingAt()) {
                    // phpinfo, stack traces and error pages print the server's own files: on a
                    // real DVWA crawl they were 48 requests that all answered 404.
                    continue;
                }
                if (ref.chars().anyMatch(Character::isLetter)) {
                    if (named == MAX_PROSE_PATHS) {
                        sink.gap(
                                "cap",
                                page.getUrl().getRequestUrl(),
                                "prose: " + MAX_PROSE_PATHS + " paths read, more not");
                        break;
                    }
                    named++;
                    sink.link(base, ref, Lead.SOURCE_LINK, "", "text");
                }
            }
            // The inline scripts, then the handlers: one request to the reader of scripts.
            List<String> scripts = new ArrayList<>(html.getInlineScripts());
            scripts.addAll(html.getEventHandlers());
            longLiterals(sink, page, JsExtractor.extract(base, scripts, sink));
            if (calls != null) {
                calls.page(page, base, html, sink);
            }
        }
    }

    /** The address a page's relative links resolve against: its {@code <base href>} or its own. */
    static CanonicalUrl base(DiscoverySource.Page page) {
        HtmlPage html = page.getHtml();
        if (html != null && html.getBaseHref() != null) {
            try {
                return new Canonicalizer().resolve(page.getUrl(), html.getBaseHref());
            } catch (Canonicalizer.RejectedUrlException e) {
                // Keep the page URL.
            }
        }
        return page.getUrl();
    }

    /**
     * What a page embeds: images (with their {@code srcset} candidates), media sources, embeds and
     * objects. Files with a static extension are dropped when followed; pages that make images,
     * such as {@code /thumbnail?id=4} or {@code /captcha.php}, are crawled like links. Read after
     * every other source, so a page's links come first within its lead budget.
     */
    static final class Embeds implements DiscoverySource {
        @Override
        public String getName() {
            return "embeds";
        }

        @Override
        public boolean accepts(Page page) {
            return page.getHtml() != null && !page.getHtml().getEmbedSrcs().isEmpty();
        }

        @Override
        public void discover(Page page, Sink sink) {
            CanonicalUrl base = base(page);
            for (String src : page.getHtml().getEmbedSrcs()) {
                sink.link(base, src, Lead.SOURCE_LINK, "", "embedded");
            }
        }
    }

    /**
     * Pages a response names in its header fields: {@code Link} (RFC 8288) with a relation that
     * names another document, as {@code <link>} in HTML, and {@code Refresh}. A {@code shortlink},
     * a stylesheet or a preload is not followed.
     */
    static final class Headers implements DiscoverySource {
        /** The relations followed, as for {@code <link rel>} in a page. */
        private static final Set<String> FOLLOWED =
                Set.of("alternate", "next", "prev", "previous", "canonical");

        /** The longest field value read, and the most links read from one response. */
        static final int MAX_VALUE = 16_384;

        static final int MAX_LINKS = 64;

        private static final Pattern REL =
                Pattern.compile("(?i)^\\s*rel\\s*=\\s*(?:\"([^\"]*)\"|([^\\s;,\"]+))");

        @Override
        public String getName() {
            return "headers";
        }

        @Override
        public boolean accepts(Page page) {
            return page.getStatus() >= 200 && page.getStatus() < 300;
        }

        @Override
        public void discover(Page page, Sink sink) {
            // At most MAX_LINKS from one answer, however many Link fields it has.
            int links = 0;
            for (String[] field : page.getResponseHeaders()) {
                if ("link".equalsIgnoreCase(field[0])) {
                    for (String target : linkTargets(field[1])) {
                        if (links++ >= MAX_LINKS) {
                            break;
                        }
                        sink.link(page.getUrl(), target, Lead.SOURCE_LINK, "", "header");
                    }
                } else if ("refresh".equalsIgnoreCase(field[0])) {
                    String target = HtmlPage.refreshUrl(field[1]);
                    if (target != null) {
                        sink.link(page.getUrl(), target, Lead.SOURCE_LINK, "", "header");
                    }
                }
            }
        }

        /** The targets of a Link field value whose relation names another document. */
        static List<String> linkTargets(String value) {
            List<String> targets = new ArrayList<>();
            int end = Math.min(value.length(), MAX_VALUE);
            int i = 0;
            while (i < end && targets.size() < MAX_LINKS) {
                int open = value.indexOf('<', i);
                if (open < 0 || open >= end) {
                    break;
                }
                int close = value.indexOf('>', open + 1);
                if (close < 0 || close >= end) {
                    break;
                }
                // The parameters run to the next comma outside a quoted string.
                int j = close + 1;
                boolean quoted = false;
                while (j < end) {
                    char c = value.charAt(j);
                    if (quoted && c == '\\') {
                        j++;
                    } else if (c == '"') {
                        quoted = !quoted;
                    } else if (c == ',' && !quoted) {
                        break;
                    }
                    j++;
                }
                String target = value.substring(open + 1, close).strip();
                if (!target.isEmpty() && followed(value.substring(close + 1, Math.min(j, end)))) {
                    targets.add(target);
                }
                i = j + 1;
            }
            return targets;
        }

        private static boolean followed(String parameters) {
            for (String parameter : parameters(parameters)) {
                Matcher m = REL.matcher(parameter);
                if (m.find()) {
                    String rel = m.group(1) != null ? m.group(1) : m.group(2);
                    for (String type : rel.toLowerCase(Locale.ROOT).strip().split("\\s+")) {
                        if (FOLLOWED.contains(type)) {
                            return true;
                        }
                    }
                    // The first rel parameter counts (RFC 8288, section 3.3).
                    return false;
                }
            }
            return false;
        }
    }

    /** The parameters of a link value, split at each semicolon outside a quoted string. */
    static List<String> parameters(String value) {
        List<String> parts = new ArrayList<>();
        int start = 0;
        boolean quoted = false;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (quoted && c == '\\') {
                i++;
            } else if (c == '"') {
                quoted = !quoted;
            } else if (c == ';' && !quoted) {
                parts.add(value.substring(start, i));
                start = i + 1;
            }
        }
        parts.add(value.substring(start));
        return parts;
    }

    /** Script literals too long to read, counted once per page. */
    static void longLiterals(DiscoverySource.Sink sink, DiscoverySource.Page page, int count) {
        if (count > 0) {
            sink.gap(
                    "cap",
                    page.getUrl().getRequestUrl(),
                    "script literals over "
                            + JsExtractor.MAX_LITERAL
                            + " characters skipped: "
                            + count);
        }
    }

    /** JavaScript files: endpoints where they are used, path literals, source maps (listed). */
    static final class Js implements DiscoverySource {
        private final ScriptCalls calls;

        Js() {
            this(null);
        }

        Js(ScriptCalls calls) {
            this.calls = calls;
        }

        @Override
        public String getName() {
            return "js";
        }

        @Override
        public boolean accepts(Page page) {
            String t = page.getMediaType();
            return t.contains("javascript")
                    || t.contains("ecmascript")
                    || (page.getHtml() == null && page.getUrl().getPath().endsWith(".js"));
        }

        @Override
        public void discover(Page page, Sink sink) {
            longLiterals(sink, page, JsExtractor.extract(page.getUrl(), page.getBody(), sink));
            if (calls != null) {
                calls.script(page.getUrl(), page.getBody(), sink);
            }
        }
    }

    /**
     * The requests scripts build, as {@code wirezap-js-calls} finds them, for one crawl: what it
     * learns of a site's wrappers from one script (their summaries) it uses on the site's other
     * scripts, and the templates of handlers that read data attributes are filled in from the
     * elements of the pages that follow.
     *
     * <p>The order the crawl reads a site's scripts in is not the order the browser runs them: a
     * chunk that calls {@code api.json(...)} can be read before the bundle that defines {@code
     * api}, when the browser source fetched the chunk first. So the scripts read before the site's
     * wrappers grew are read again with them, within limits.
     */
    static final class ScriptCalls {
        static final int MAX_TEMPLATES_PER_ORIGIN = 100;
        static final int MAX_ELEMENTS_PER_ORIGIN = 2000;
        static final int MAX_FILLED_PER_ORIGIN = 5000;

        /** The most script text of one site kept to read again, in characters. */
        static final int MAX_KEPT_CHARS_PER_ORIGIN = 4 * 1024 * 1024;

        /** The most script text kept to read again over all sites, in characters. */
        static final long MAX_KEPT_CHARS = 16L * 1024 * 1024;

        /** The most script text of one site read again over the crawl, in characters. */
        static final long MAX_REREAD_CHARS_PER_ORIGIN = 32L * 1024 * 1024;

        /** Rounds of reading again after one script: each can teach more wrappers. */
        static final int MAX_REREAD_ROUNDS = 3;

        /** What reads one script with what the site's other scripts taught: the program. */
        interface Analyser {
            JsCalls.Result analyse(String source, List<String> known);
        }

        private final Analyser analyser;
        private final int maxKeptCharsPerOrigin;
        private final long maxKeptChars;
        private final long maxRereadCharsPerOrigin;
        private final JsCalls.Known known = new JsCalls.Known();
        private final Map<String, Site> sites = new LinkedHashMap<>();

        /** Guards {@link #keptChars}, taken inside a site's lock. */
        private final Object keptLock = new Object();

        private long keptChars;

        /** What one site's scripts and pages gave: templates, elements and what was filled in. */
        private static final class Site {
            final List<JsCalls.Template> templates = new ArrayList<>();
            final List<Placed> elements = new ArrayList<>();
            final Set<String> elementKeys = new HashSet<>();
            final Set<String> filled = new HashSet<>();

            /** The site's scripts read so far, to read again when its wrappers grow. */
            final List<Kept> kept = new ArrayList<>();

            /** Their sources: a page template's inline script is kept once, not for every page. */
            final Set<String> keptSources = new HashSet<>();

            long keptChars;
            long rereadChars;

            /**
             * How often the site's wrappers grew; a script read before the last time is read again.
             */
            int learned;

            boolean keptCapped;
            boolean rereadCapped;
        }

        /** A script (or a page's scripts and handlers) and the time its site's wrappers it knew. */
        private static final class Kept {
            final CanonicalUrl at;
            final CanonicalUrl base;
            final String source;
            int readAt;

            Kept(CanonicalUrl at, CanonicalUrl base, String source, int readAt) {
                this.at = at;
                this.base = base;
                this.source = source;
                this.readAt = readAt;
            }
        }

        /** An element with data attributes, with the address its page resolves against. */
        private record Placed(CanonicalUrl base, HtmlPage.DataElement element) {}

        ScriptCalls(JsCalls analyser) {
            this(
                    analyser::analyse,
                    MAX_KEPT_CHARS_PER_ORIGIN,
                    MAX_KEPT_CHARS,
                    MAX_REREAD_CHARS_PER_ORIGIN);
        }

        /** With other limits on the script text kept and read again (tests). */
        ScriptCalls(
                Analyser analyser,
                int maxKeptCharsPerOrigin,
                long maxKeptChars,
                long maxRereadCharsPerOrigin) {
            this.analyser = analyser;
            this.maxKeptCharsPerOrigin = maxKeptCharsPerOrigin;
            this.maxKeptChars = maxKeptChars;
            this.maxRereadCharsPerOrigin = maxRereadCharsPerOrigin;
        }

        private Site site(String origin) {
            synchronized (sites) {
                Site s = sites.get(origin);
                if (s == null) {
                    if (sites.size() >= JsCalls.Known.MAX_ORIGINS) {
                        return new Site();
                    }
                    s = new Site();
                    sites.put(origin, s);
                }
                return s;
            }
        }

        /**
         * A script file: its calls, and its templates filled in from the elements of the site's
         * pages, those seen so far and those that follow.
         */
        void script(CanonicalUrl url, String source, DiscoverySource.Sink sink) {
            List<JsCalls.Template> found = analyse(url, url, source, sink);
            if (!found.isEmpty()) {
                learn(url.getOrigin(), found, List.of(), sink);
            }
        }

        /**
         * A page: the calls of its scripts and handlers, read together as the browser runs them in
         * one global scope; then its elements filled in with those templates and the site's.
         */
        void page(
                DiscoverySource.Page page,
                CanonicalUrl base,
                HtmlPage html,
                DiscoverySource.Sink sink) {
            StringBuilder source = new StringBuilder();
            for (String script : html.getInlineScripts()) {
                source.append(script).append("\n;\n");
            }
            for (String handler : html.getEventHandlers()) {
                // A handler's this is its element: el.dataset.call is this.dataset.call there.
                source.append("(function (event) {\n").append(handler).append("\n});\n");
            }
            List<JsCalls.Template> found = List.of();
            if (source.length() > 0) {
                found = analyse(page.getUrl(), base, source.toString(), sink);
            }
            List<Placed> placed = new ArrayList<>();
            for (HtmlPage.DataElement e : html.getDataElements()) {
                placed.add(new Placed(base, e));
            }
            if (!found.isEmpty() || !placed.isEmpty()) {
                learn(page.getUrl().getOrigin(), found, placed, sink);
            }
        }

        /** Keeps new templates and elements, and fills in every pair that is new. */
        private void learn(
                String origin,
                List<JsCalls.Template> templates,
                List<Placed> elements,
                DiscoverySource.Sink sink) {
            Site site = site(origin);
            List<JsCalls.Template> allTemplates;
            List<Placed> allElements;
            synchronized (site) {
                for (JsCalls.Template t : templates) {
                    if (site.templates.size() < MAX_TEMPLATES_PER_ORIGIN
                            && !site.templates.contains(t)) {
                        site.templates.add(t);
                    }
                }
                for (Placed p : elements) {
                    String key = p.base().getDedupKey() + " " + p.element().attributes();
                    if (site.elements.size() < MAX_ELEMENTS_PER_ORIGIN
                            && site.elementKeys.add(key)) {
                        site.elements.add(p);
                    }
                }
                allTemplates = new ArrayList<>(site.templates);
                allElements = new ArrayList<>(site.elements);
            }
            for (JsCalls.Template t : allTemplates) {
                for (Placed p : allElements) {
                    fill(site, t, p, sink);
                }
            }
        }

        private List<JsCalls.Template> analyse(
                CanonicalUrl at, CanonicalUrl base, String source, DiscoverySource.Sink sink) {
            String origin = at.getOrigin();
            Site site = site(origin);
            int knew;
            synchronized (site) {
                knew = site.learned;
            }
            JsCalls.Result r = analyser.analyse(source, known.get(origin));
            if (r == null) {
                return List.of();
            }
            boolean grew = known.add(origin, r.summaries());
            for (JsCalls.Call c : r.calls()) {
                report(base, c.kind(), c.method(), c.url(), c.contentType(), c.body(), "", sink);
            }
            if (r.truncated()) {
                sink.gap("cap", at.getRequestUrl(), "script analysis ended at its limits");
            }
            if (!keep(site, origin, at, base, source, knew, grew, sink)) {
                return r.templates();
            }
            List<JsCalls.Template> templates = new ArrayList<>(r.templates());
            templates.addAll(readAgain(site, origin, sink));
            return templates;
        }

        /**
         * Keeps a script to read again, within the limits; when its own wrappers are new, the site
         * has learned once more, and the script knew them as it was read.
         *
         * @return whether the site's scripts are due to be read again: its wrappers grew with this
         *     script, or while it was read.
         */
        private boolean keep(
                Site site,
                String origin,
                CanonicalUrl at,
                CanonicalUrl base,
                String source,
                int knew,
                boolean grew,
                DiscoverySource.Sink sink) {
            boolean registered;
            synchronized (sites) {
                // Past the most sites, a site is not kept: neither are its scripts.
                registered = sites.get(origin) == site;
            }
            boolean capped = false;
            boolean due;
            synchronized (site) {
                if (grew) {
                    site.learned++;
                }
                int readAt = grew ? site.learned : knew;
                due = grew || readAt < site.learned;
                if (registered && !site.keptSources.contains(source)) {
                    synchronized (keptLock) {
                        if (site.keptChars + source.length() <= maxKeptCharsPerOrigin
                                && keptChars + source.length() <= maxKeptChars) {
                            site.kept.add(new Kept(at, base, source, readAt));
                            site.keptSources.add(source);
                            site.keptChars += source.length();
                            keptChars += source.length();
                        } else if (!site.keptCapped) {
                            site.keptCapped = true;
                            capped = true;
                        }
                    }
                }
            }
            if (capped) {
                sink.gap(
                        "cap",
                        at.getRequestUrl(),
                        "scripts: more than can be kept to read again once the site's wrappers"
                                + " are known; calls through wrappers defined later may be missed");
            }
            return due;
        }

        /**
         * Reads again the site's scripts read before its wrappers last grew: their calls through
         * those wrappers are found now, and are reported for the script that taught them.
         */
        private List<JsCalls.Template> readAgain(
                Site site, String origin, DiscoverySource.Sink sink) {
            List<JsCalls.Template> templates = new ArrayList<>();
            for (int round = 0; round < MAX_REREAD_ROUNDS; round++) {
                List<Kept> due = new ArrayList<>();
                synchronized (site) {
                    for (Kept k : site.kept) {
                        if (k.readAt < site.learned) {
                            // Taken by this thread: another one does not read it again too.
                            k.readAt = site.learned;
                            due.add(k);
                        }
                    }
                }
                boolean grew = false;
                for (Kept k : due) {
                    boolean over;
                    boolean capped = false;
                    synchronized (site) {
                        over = site.rereadChars + k.source.length() > maxRereadCharsPerOrigin;
                        if (over) {
                            capped = !site.rereadCapped;
                            site.rereadCapped = true;
                        } else {
                            site.rereadChars += k.source.length();
                        }
                    }
                    if (over) {
                        if (capped) {
                            sink.gap(
                                    "cap",
                                    k.at.getRequestUrl(),
                                    "scripts: read again up to "
                                            + maxRereadCharsPerOrigin
                                            + " characters once the site's wrappers were known,"
                                            + " no more");
                        }
                        return templates;
                    }
                    JsCalls.Result r = analyser.analyse(k.source, known.get(origin));
                    if (r == null) {
                        continue;
                    }
                    if (known.add(origin, r.summaries())) {
                        synchronized (site) {
                            site.learned++;
                            k.readAt = site.learned;
                        }
                        grew = true;
                    }
                    for (JsCalls.Call c : r.calls()) {
                        report(
                                k.base,
                                c.kind(),
                                c.method(),
                                c.url(),
                                c.contentType(),
                                c.body(),
                                "",
                                sink);
                    }
                    templates.addAll(r.templates());
                }
                if (!grew) {
                    break;
                }
            }
            return templates;
        }

        private static void fill(
                Site site, JsCalls.Template t, Placed p, DiscoverySource.Sink sink) {
            Map<String, String> attributes = p.element().attributes();
            String url = JsCalls.fill(t.url(), attributes);
            if (url == null || url.isBlank()) {
                return;
            }
            String method = t.method().isEmpty() ? "GET" : JsCalls.fill(t.method(), attributes);
            if (method == null || !method.matches("(?i)GET|POST|PUT|PATCH|DELETE|HEAD")) {
                return;
            }
            String ct = JsCalls.fill(t.contentType(), attributes);
            String body = JsCalls.fill(t.body(), attributes);
            String key =
                    p.base().getDedupKey() + " " + t.kind() + " " + method + " " + url + " " + body;
            synchronized (site) {
                if (site.filled.size() >= MAX_FILLED_PER_ORIGIN) {
                    return;
                }
                if (!site.filled.add(key)) {
                    return;
                }
            }
            report(
                    p.base(),
                    t.kind(),
                    method.toUpperCase(Locale.ROOT),
                    url.trim(),
                    ct == null ? "" : ct,
                    body == null ? "" : body,
                    p.element().text(),
                    sink);
        }

        /**
         * One request a script builds: a read is followed like a link; a write whose body is known
         * is an operation (recorded, or sent by a crawl that sends changes); one whose body is not
         * known is listed.
         */
        private static void report(
                CanonicalUrl base,
                String kind,
                String method,
                String url,
                String contentType,
                String body,
                String text,
                DiscoverySource.Sink sink) {
            if (!"fetch".equals(kind) || "GET".equals(method) || "HEAD".equals(method)) {
                String reason =
                        switch (kind) {
                            case "script" -> "script a script loads";
                            case "navigate" -> "page a script goes to";
                            default -> "call a script builds";
                        };
                sink.link(base, url, Lead.SOURCE_JS, text, reason);
            } else if (body != null) {
                sink.operation(
                        base,
                        url,
                        method,
                        Lead.SOURCE_JS,
                        "api call a script builds (" + method + ")",
                        text,
                        contentType,
                        body);
            } else {
                sink.note(base, url, method, Lead.SOURCE_JS, "api call not made (" + method + ")");
            }
        }
    }

    /** robots.txt read as discovery: Allow, Disallow and Sitemap lines (not obeyed). */
    static final class Robots implements DiscoverySource {
        @Override
        public String getName() {
            return "robots";
        }

        @Override
        public boolean accepts(Page page) {
            return page.getUrl().getPath().equals("/robots.txt") && page.getHtml() == null;
        }

        @Override
        public void discover(Page page, DiscoverySource.Sink sink) {
            String body = page.getBody();
            int from = 0;
            int lines = 0;
            while (from < body.length()) {
                if (lines++ == MAX_ROBOTS_LINES) {
                    sink.gap(
                            "cap",
                            page.getUrl().getRequestUrl(),
                            "robots.txt: " + MAX_ROBOTS_LINES + " lines read, more not");
                    break;
                }
                int eol = body.indexOf('\n', from);
                if (eol < 0) {
                    eol = body.length();
                }
                String line = body.substring(from, eol);
                from = eol + 1;
                if (line.endsWith("\r")) {
                    line = line.substring(0, line.length() - 1);
                }
                String l = line;
                int hash = l.indexOf('#');
                if (hash >= 0) {
                    l = l.substring(0, hash);
                }
                int colon = l.indexOf(':');
                if (colon < 0) {
                    continue;
                }
                String field = l.substring(0, colon).trim().toLowerCase(Locale.ROOT);
                String value = l.substring(colon + 1).trim();
                if (value.isEmpty()) {
                    continue;
                }
                if ("sitemap".equals(field)) {
                    sink.link(page.getUrl(), value, Lead.SOURCE_ROBOTS, "", "");
                } else if ("allow".equals(field) || "disallow".equals(field)) {
                    int star = value.indexOf('*');
                    String path = star >= 0 ? value.substring(0, star) : value;
                    if (path.endsWith("$")) {
                        path = path.substring(0, path.length() - 1);
                    }
                    if (path.startsWith("/") && path.length() > 1) {
                        sink.link(page.getUrl(), path, Lead.SOURCE_ROBOTS, "", "");
                    }
                }
            }
        }
    }

    /** sitemap.xml and sitemap indexes. */
    /**
     * RSS and Atom feeds: the channel's and every item's {@code <link>URL</link>}, and Atom's
     * {@code <link href="URL"/>}. Scanned with indexOf (linear on any input).
     */
    static final class Feed implements DiscoverySource {
        private static final int MAX_FEED_LINKS = 5000;

        @Override
        public String getName() {
            return "feed";
        }

        @Override
        public boolean accepts(Page page) {
            if (page.getHtml() != null) {
                return false;
            }
            String body = page.getBody();
            String head = body.substring(0, Math.min(body.length(), 2048));
            return head.contains("<rss") || head.contains("<feed") || head.contains("<rdf:RDF");
        }

        @Override
        public void discover(Page page, DiscoverySource.Sink sink) {
            String body = page.getBody();
            int from = 0;
            int n = 0;
            while (true) {
                int open = indexOfIgnoreCase(body, "<link", from, body.length());
                if (open < 0) {
                    break;
                }
                // Every <link> counts, read or not: an unclosed one cannot make the scan long.
                if (n++ == MAX_FEED_LINKS) {
                    sink.gap(
                            "cap",
                            page.getUrl().getRequestUrl(),
                            "feed: " + MAX_FEED_LINKS + " links read, more not");
                    break;
                }
                int end = body.indexOf('>', open);
                if (end < 0) {
                    break;
                }
                from = end + 1;
                char after = open + 5 < body.length() ? body.charAt(open + 5) : '>';
                if (after != '>'
                        && after != ' '
                        && after != '/'
                        && after != '\t'
                        && after != '\n'
                        && after != '\r') {
                    continue;
                }
                String tag = body.substring(open, end);
                String href = attribute(tag, "href");
                if (href == null && body.charAt(end - 1) != '/') {
                    int close =
                            indexOfIgnoreCase(
                                    body, "</link>", end, Math.min(body.length(), end + 4096 + 7));
                    if (close < 0) {
                        continue;
                    }
                    href = body.substring(end + 1, close).strip();
                    if (href.startsWith("<![CDATA[") && href.endsWith("]]>")) {
                        href = href.substring(9, href.length() - 3).strip();
                    }
                    from = close + 7;
                }
                if (href == null || href.isEmpty() || href.length() > 2048) {
                    continue;
                }
                sink.link(page.getUrl(), href.replace("&amp;", "&"), Lead.SOURCE_FEED, "", "");
            }
        }

        private static String attribute(String tag, String name) {
            String lower = tag.toLowerCase(Locale.ROOT);
            int i = lower.indexOf(name + "=");
            if (i < 0 || (i > 0 && !Character.isWhitespace(lower.charAt(i - 1)))) {
                return null;
            }
            int v = i + name.length() + 1;
            if (v >= tag.length()) {
                return null;
            }
            char q = tag.charAt(v);
            if (q == '"' || q == '\'') {
                int close = tag.indexOf(q, v + 1);
                return close < 0 ? null : tag.substring(v + 1, close);
            }
            int stop = v;
            while (stop < tag.length() && !Character.isWhitespace(tag.charAt(stop))) {
                stop++;
            }
            String value = tag.substring(v, stop);
            return stop == tag.length() && value.endsWith("/")
                    ? value.substring(0, value.length() - 1)
                    : value;
        }
    }

    /** What a gzipped body inflated to, up to a limit. */
    record Gunzipped(String text, boolean overLimit, String broken) {}

    static boolean isGzip(byte[] bytes) {
        return bytes != null
                && bytes.length >= 2
                && bytes[0] == (byte) 0x1f
                && bytes[1] == (byte) 0x8b;
    }

    /**
     * Inflates a gzip body, reading in a loop that stops at {@code limit} bytes of output: a small
     * body can inflate to gigabytes, so it is never inflated without the limit.
     */
    static Gunzipped gunzip(byte[] bytes, int limit) {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        boolean over = false;
        String broken = null;
        try (java.util.zip.GZIPInputStream in =
                new java.util.zip.GZIPInputStream(new java.io.ByteArrayInputStream(bytes), 8192)) {
            byte[] buf = new byte[8192];
            while (true) {
                int room = limit - out.size();
                if (room <= 0) {
                    over = in.read() != -1;
                    break;
                }
                int n = in.read(buf, 0, Math.min(buf.length, room));
                if (n < 0) {
                    break;
                }
                out.write(buf, 0, n);
            }
        } catch (java.io.IOException | RuntimeException e) {
            broken = e.getClass().getSimpleName();
        }
        return new Gunzipped(
                new String(out.toByteArray(), java.nio.charset.StandardCharsets.UTF_8),
                over,
                broken);
    }

    static final class Sitemap implements DiscoverySource {
        @Override
        public String getName() {
            return "sitemap";
        }

        @Override
        public boolean accepts(Page page) {
            if (page.getHtml() != null) {
                return false;
            }
            String body;
            if (isGzip(page.getResponseBytes())) {
                // Only the start is inflated to decide.
                body = gunzip(page.getResponseBytes(), 2048).text();
            } else {
                body = page.getBody();
            }
            String head = body.substring(0, Math.min(body.length(), 2048));
            return head.contains("<urlset") || head.contains("<sitemapindex");
        }

        @Override
        public void discover(Page page, DiscoverySource.Sink sink) {
            String body;
            byte[] bytes = page.getResponseBytes();
            if (isGzip(bytes)) {
                Gunzipped g = gunzip(bytes, MAX_GUNZIPPED_SITEMAP_BYTES);
                body = g.text();
                if (g.overLimit()) {
                    sink.gap(
                            "cap",
                            page.getUrl().getRequestUrl(),
                            "gzipped sitemap: inflated to "
                                    + MAX_GUNZIPPED_SITEMAP_BYTES
                                    + " bytes, the rest not read");
                } else if (g.broken() != null) {
                    sink.gap(
                            "error",
                            page.getUrl().getRequestUrl(),
                            "gzipped sitemap: broken ("
                                    + g.broken()
                                    + "), what was inflated is read");
                }
            } else {
                body = page.getBody();
            }
            // indexOf, not a regex: linear on any input.
            int from = 0;
            int n = 0;
            int oversized = 0;
            while (true) {
                int open = indexOfIgnoreCase(body, "<loc>", from, body.length());
                if (open < 0) {
                    break;
                }
                if (n == MAX_SITEMAP_ENTRIES) {
                    sink.gap(
                            "cap",
                            page.getUrl().getRequestUrl(),
                            "sitemap: " + MAX_SITEMAP_ENTRIES + " entries read, more not");
                    break;
                }
                int startOfValue = open + 5;
                int close = indexOfIgnoreCase(body, "</loc>", startOfValue, body.length());
                if (close < 0) {
                    break;
                }
                from = close + 6;
                // Whitespace around the value is skipped without copying it (a <loc> may hold a
                // megabyte of it); a value still over the limit is dropped and parsing goes on.
                int a = startOfValue;
                int z = close;
                while (a < z && Character.isWhitespace(body.charAt(a))) {
                    a++;
                }
                while (z > a && Character.isWhitespace(body.charAt(z - 1))) {
                    z--;
                }
                if (z - a > MAX_LOC_LENGTH + 32) {
                    oversized++;
                    continue;
                }
                String loc = body.substring(a, z);
                if (loc.startsWith("<![CDATA[") && loc.endsWith("]]>")) {
                    loc = loc.substring(9, loc.length() - 3).strip();
                }
                n++;
                sink.link(page.getUrl(), loc.replace("&amp;", "&"), Lead.SOURCE_SITEMAP, "", "");
            }
            if (oversized > 0) {
                sink.gap(
                        "cap",
                        page.getUrl().getRequestUrl(),
                        "sitemap: <loc> over "
                                + MAX_LOC_LENGTH
                                + " characters skipped: "
                                + oversized);
            }
        }
    }

    /**
     * The first index of an ASCII needle (lower case) in [from, limit), ignoring case, on the
     * original text: lower-casing a copy can change its length (U+0130) and shift every index.
     */
    static int indexOfIgnoreCase(String s, String needle, int from, int limit) {
        int m = needle.length();
        char first = needle.charAt(0);
        for (int i = Math.max(0, from); i + m <= limit; i++) {
            char c = s.charAt(i);
            if ((c == first || Character.toLowerCase(c) == first)
                    && s.regionMatches(true, i, needle, 0, m)) {
                return i;
            }
        }
        return -1;
    }

    /**
     * OpenAPI 3 and Swagger 2 JSON: GET operations become leads (path parameters from examples or
     * 1), others are listed. Servers are scope-checked by the sink like every lead.
     */
    /**
     * Links in JSON answers: string values of href, url, link, next, self or path keys that look
     * like a path or an http URL (a list the page loads with fetch, a HAL or JSON:API link).
     */
    static final class JsonLinks implements DiscoverySource {
        private static final java.util.Set<String> KEYS =
                java.util.Set.of(
                        "href",
                        "url",
                        "link",
                        "next",
                        "prev",
                        "self",
                        "path",
                        "uri",
                        "previous",
                        "first",
                        "last",
                        "related",
                        "location",
                        "canonical",
                        "alternate");

        /**
         * Whether a key names an address: one of the link relations, or a name that ends as the
         * APIs write them ({@code html_url}, {@code avatarUrl}, {@code download_uri}, {@code
         * edit_href}), also in the plural ({@code urls}). Only {@code url}, {@code href} and a few
         * relations were read before, which is none of the links of an answer written that way.
         */
        static boolean isLinkKey(String key) {
            String k = key.toLowerCase(Locale.ROOT);
            if (KEYS.contains(k)) {
                return true;
            }
            if (k.endsWith("s")) {
                k = k.substring(0, k.length() - 1);
            }
            return k.endsWith("url")
                    || k.endsWith("uri")
                    || k.endsWith("href")
                    || k.endsWith("link");
        }

        /**
         * Reports what a member of an object links: its value, or each text of a list.
         *
         * @return the number of links reported.
         */
        private static int linksOf(
                Page page, DiscoverySource.Sink sink, String key, Object value, int room) {
            if (!isLinkKey(key)) {
                return 0;
            }
            if (value instanceof String) {
                if (looksLikeLink((String) value)) {
                    sink.link(page.getUrl(), (String) value, Lead.SOURCE_JSON, "", "");
                    return 1;
                }
                return 0;
            }
            int found = 0;
            if (value instanceof List) {
                for (Object e : (List<?>) value) {
                    if (found >= room) {
                        break;
                    }
                    if (e instanceof String && looksLikeLink((String) e)) {
                        sink.link(page.getUrl(), (String) e, Lead.SOURCE_JSON, "", "");
                        found++;
                    }
                }
            }
            return found;
        }

        private static final int MAX_NODES = 20_000;
        private static final int MAX_LINKS = 1000;

        @Override
        public String getName() {
            return "json";
        }

        @Override
        public boolean accepts(Page page) {
            if (!page.getMediaType().contains("json")) {
                return false;
            }
            String b = page.getBody();
            String head = b.substring(0, Math.min(b.length(), 4096));
            return !head.contains("\"openapi\"") && !head.contains("\"swagger\"");
        }

        @Override
        public void discover(Page page, DiscoverySource.Sink sink) {
            if (page.getBody().length() > MAX_JSON_CHARS) {
                sink.gap("cap", page.getUrl().getRequestUrl(), "json: over 2 MB, not parsed");
                return;
            }
            // The spider's own reader first: it takes a long document in one pass, where json-lib
            // took more than half a minute for 2 MB of small objects. What is not strict JSON is
            // left to json-lib, if it is short enough for it.
            Object json = strictJson(page.getBody());
            if (json == null) {
                try {
                    json = lenientJson(page.getBody(), true);
                } catch (JSONException | ClassCastException e) {
                    return;
                }
            }
            java.util.ArrayDeque<Object> todo = new java.util.ArrayDeque<>();
            todo.add(json);
            int nodes = 0;
            int links = 0;
            while (!todo.isEmpty() && nodes++ < MAX_NODES && links < MAX_LINKS) {
                Object o = todo.poll();
                if (o instanceof JSONObject) {
                    JSONObject obj = (JSONObject) o;
                    for (String k : sortedKeys(obj)) {
                        Object v = obj.opt(k);
                        links += linksOf(page, sink, k, v, MAX_LINKS - links);
                        if (v instanceof JSONObject || v instanceof JSONArray) {
                            todo.add(v);
                        }
                    }
                } else if (o instanceof JSONArray) {
                    for (Object v : (JSONArray) o) {
                        if (v instanceof JSONObject || v instanceof JSONArray) {
                            todo.add(v);
                        }
                    }
                } else if (o instanceof Map) {
                    Map<?, ?> obj = (Map<?, ?>) o;
                    for (String k : sortedKeys(obj)) {
                        Object v = obj.get(k);
                        links += linksOf(page, sink, k, v, MAX_LINKS - links);
                        if (v instanceof Map || v instanceof List) {
                            todo.add(v);
                        }
                    }
                } else if (o instanceof List) {
                    for (Object v : (List<?>) o) {
                        if (v instanceof Map || v instanceof List) {
                            todo.add(v);
                        }
                    }
                }
            }
            if (links >= MAX_LINKS) {
                sink.gap(
                        "cap",
                        page.getUrl().getRequestUrl(),
                        "json: " + MAX_LINKS + " links read, more not");
            } else if (!todo.isEmpty()) {
                sink.gap(
                        "cap",
                        page.getUrl().getRequestUrl(),
                        "json: " + MAX_NODES + " nodes read, more not");
            }
        }

        private static boolean looksLikeLink(String v) {
            return v.length() <= 2048
                    && !v.startsWith("//")
                    && (v.startsWith("/") || v.startsWith("http://") || v.startsWith("https://"))
                    && v.chars().noneMatch(Character::isWhitespace);
        }
    }

    static final class OpenApi implements DiscoverySource {
        @Override
        public String getName() {
            return "openapi";
        }

        @Override
        public boolean accepts(Page page) {
            if (!page.getMediaType().contains("json")
                    && !page.getUrl().getPath().endsWith(".json")) {
                return false;
            }
            String b = page.getBody();
            String head = b.substring(0, Math.min(b.length(), 4096));
            return head.contains("\"openapi\"") || head.contains("\"swagger\"");
        }

        @Override
        public void discover(Page page, DiscoverySource.Sink sink) {
            JSON json;
            try {
                // A description served with a byte order mark, or after a blank line, was not
                // read at all.
                json = lenientJson(page.getBody(), false);
            } catch (JSONException | ClassCastException e) {
                return;
            }
            if (!(json instanceof JSONObject)) {
                return;
            }
            JSONObject spec = (JSONObject) json;
            Object pathsObj = spec.opt("paths");
            if (!(pathsObj instanceof JSONObject)) {
                return;
            }
            List<String> bases = new ArrayList<>();
            Object servers = spec.opt("servers");
            if (servers instanceof JSONArray) {
                for (Object s : (JSONArray) servers) {
                    if (s instanceof JSONObject && ((JSONObject) s).opt("url") instanceof String) {
                        bases.add(serverUrl((JSONObject) s));
                    }
                }
            }
            if (spec.has("swagger")) {
                String host = spec.optString("host", "");
                String basePath = spec.optString("basePath", "");
                String scheme = "";
                Object schemes = spec.opt("schemes");
                if (schemes instanceof JSONArray && !((JSONArray) schemes).isEmpty()) {
                    scheme = ((JSONArray) schemes).getString(0);
                }
                if (host.isEmpty()) {
                    bases.add(basePath);
                } else {
                    bases.add(
                            (scheme.isEmpty() ? page.getUrl().getScheme() : scheme)
                                    + "://"
                                    + host
                                    + basePath);
                }
            }
            if (bases.isEmpty()) {
                bases.add("/");
            }
            // Every relative or same-origin server is used; another origin's paths go to the
            // sink too, which records them as scope gaps and never requests them.
            List<String> usable = new ArrayList<>();
            List<String> other = new ArrayList<>();
            for (String b : bases) {
                if (!b.contains("://")
                        || b.startsWith(page.getUrl().getOrigin() + "/")
                        || b.equals(page.getUrl().getOrigin())) {
                    usable.add(b);
                } else {
                    other.add(b);
                }
            }
            List<String> ordered = new ArrayList<>(usable);
            ordered.addAll(other);
            OpenApiSample sample = new OpenApiSample(spec);
            for (String base : ordered) {
                operations(page, sink, base, (JSONObject) pathsObj, sample);
            }
        }

        private static void operations(
                Page page,
                DiscoverySource.Sink sink,
                String base,
                JSONObject paths,
                OpenApiSample sample) {
            int n = 0;
            for (String keyObj : sortedKeys(paths)) {
                String path = keyObj.toString();
                Object itemObj = sample.resolve(paths.get(path));
                if (!(itemObj instanceof JSONObject) || ((JSONObject) itemObj).isNullObject()) {
                    continue;
                }
                JSONObject item = (JSONObject) itemObj;
                for (String mObj : sortedKeys(item)) {
                    String method = mObj.toString().toUpperCase(Locale.ROOT);
                    if (!List.of("GET", "PUT", "POST", "DELETE", "PATCH", "HEAD", "OPTIONS")
                            .contains(method)) {
                        continue;
                    }
                    if (n++ >= MAX_OPENAPI_OPERATIONS) {
                        sink.gap(
                                "cap",
                                page.getUrl().getRequestUrl(),
                                "openapi: "
                                        + MAX_OPENAPI_OPERATIONS
                                        + " operations read, more not");
                        return;
                    }
                    Object opObj = item.get(mObj);
                    JSONObject op =
                            opObj instanceof JSONObject && !((JSONObject) opObj).isNullObject()
                                    ? (JSONObject) opObj
                                    : new JSONObject();
                    List<JSONObject> parameters = sample.parameters(item, op);
                    String address = join(base, fillPath(path, parameters, sample));
                    String required = address + query(parameters, sample, false);
                    // Every parameter the definition declares is a place the scanner can attack:
                    // the optional ones too, in a request of their own.
                    String declared = address + query(parameters, sample, true);
                    String operationId = op.optString("operationId", "");
                    if ("GET".equals(method)) {
                        sink.link(page.getUrl(), required, Lead.SOURCE_OPENAPI, operationId, "");
                        if (!declared.equals(required)) {
                            sink.link(
                                    page.getUrl(), declared, Lead.SOURCE_OPENAPI, operationId, "");
                        }
                        continue;
                    }
                    String reason = "api operation not called (" + method + ")";
                    OpenApiSample.Body body =
                            RECORDED_METHODS.contains(method) ? sample.requestBody(item, op) : null;
                    if (body == null) {
                        sink.note(page.getUrl(), required, method, Lead.SOURCE_OPENAPI, reason);
                    } else {
                        sink.operation(
                                page.getUrl(),
                                declared,
                                method,
                                Lead.SOURCE_OPENAPI,
                                reason,
                                (operationId + " " + op.optString("summary", "")).trim(),
                                body.contentType(),
                                body.text());
                    }
                }
            }
        }

        /**
         * The address of a server with its variables filled in: {@code /api/{version}} with a
         * default of {@code v2} is {@code /api/v2}. A variable was cut out before, which left
         * {@code /api/}: every operation of the description was then asked for at an address the
         * site does not have. One without a default or a first allowed value is still cut.
         */
        static String serverUrl(JSONObject server) {
            String url = server.getString("url");
            JSONObject variables = server.optJSONObject("variables");
            Matcher m = Pattern.compile("\\{([^}]*)}").matcher(url);
            StringBuffer sb = new StringBuffer();
            while (m.find()) {
                String value = "";
                JSONObject variable =
                        variables == null || variables.isNullObject()
                                ? null
                                : variables.optJSONObject(m.group(1));
                if (variable != null && !variable.isNullObject()) {
                    Object standard = variable.opt("default");
                    Object allowed = variable.opt("enum");
                    if (standard instanceof String || standard instanceof Number) {
                        value = String.valueOf(standard);
                    } else if (allowed instanceof JSONArray && !((JSONArray) allowed).isEmpty()) {
                        Object first = ((JSONArray) allowed).get(0);
                        if (first instanceof String || first instanceof Number) {
                            value = String.valueOf(first);
                        }
                    }
                }
                m.appendReplacement(sb, Matcher.quoteReplacement(value));
            }
            m.appendTail(sb);
            return sb.toString();
        }

        private static String join(String base, String path) {
            if (base.endsWith("/") && path.startsWith("/")) {
                return base + path.substring(1);
            }
            return base + path;
        }

        private static String fillPath(
                String path, List<JSONObject> parameters, OpenApiSample sample) {
            Matcher m = Pattern.compile("\\{([^}]+)}").matcher(path);
            StringBuffer sb = new StringBuffer();
            while (m.find()) {
                String value = "1";
                for (JSONObject p : parameters) {
                    if ("path".equals(p.optString("in"))
                            && m.group(1).equals(p.optString("name"))) {
                        value = sample.parameterValue(p);
                    }
                }
                m.appendReplacement(sb, Matcher.quoteReplacement(pathValue(value)));
            }
            m.appendTail(sb);
            return sb.toString();
        }

        /** A path parameter's value as one segment: what would end or split it is encoded. */
        private static String pathValue(String value) {
            return value.isEmpty() || value.matches("[A-Za-z0-9._~!$&'()*+,;=:@-]+")
                    ? (value.isEmpty() ? "1" : value)
                    : OpenApiSample.encode(value);
        }

        /**
         * The query of the operation's parameters with a value each: the required ones, or all the
         * definition declares (up to {@link #MAX_OPENAPI_QUERY_PARAMETERS}).
         */
        private static String query(
                List<JSONObject> parameters, OpenApiSample sample, boolean optional) {
            StringBuilder sb = new StringBuilder();
            int n = 0;
            for (JSONObject p : parameters) {
                String name = p.optString("name");
                if (!"query".equals(p.optString("in"))
                        || name.isEmpty()
                        || !(optional || p.optBoolean("required", false))) {
                    continue;
                }
                if (n++ >= MAX_OPENAPI_QUERY_PARAMETERS) {
                    break;
                }
                sb.append(sb.length() == 0 ? '?' : '&')
                        .append(OpenApiSample.encode(name))
                        .append('=')
                        .append(OpenApiSample.encode(sample.parameterValue(p)));
            }
            return sb.toString();
        }
    }
}
