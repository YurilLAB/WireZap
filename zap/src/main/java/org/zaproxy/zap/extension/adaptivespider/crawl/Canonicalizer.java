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

import java.net.IDN;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.apache.commons.httpclient.URI;
import org.apache.commons.httpclient.URIException;

/**
 * The one URL canonicaliser shared by the frontier, the dedup sets, the template learner and the
 * scope checks.
 */
public final class Canonicalizer {

    /** Parameter names that carry a session ID: dropped from the dedup key, never the request. */
    static final Set<String> SESSION_NAMES =
            Set.of(
                    "jsessionid",
                    "phpsessid",
                    "aspsessionid",
                    "asp.net_sessionid",
                    "sid",
                    "sessid",
                    "sessionid",
                    "session_id",
                    "session",
                    "cfid",
                    "cftoken",
                    "zenid",
                    "oscsid");

    /** Parameter names that carry a per-visit token or a cache buster. */
    static final Set<String> TOKEN_NAMES =
            Set.of(
                    "nonce",
                    "token",
                    "csrf",
                    "_csrf",
                    "csrf_token",
                    "csrftoken",
                    "csrfmiddlewaretoken",
                    "xsrf",
                    "_xsrf",
                    "xsrf_token",
                    "authenticity_token",
                    "__requestverificationtoken",
                    "_token",
                    "anticsrf",
                    "_",
                    "cb",
                    "cachebuster",
                    "cache_buster",
                    "nocache",
                    "ts",
                    "timestamp",
                    "rnd",
                    "rand",
                    "random");

    /**
     * Names that also name content (a conference session, the state of a reset link): dropped
     * unless the value is a word (U2), or a short number once a page proved the name names content
     * (see {@link #notePage(String)}).
     */
    static final Set<String> CONTENT_LIKE_NAMES =
            Set.of("session", "sid", "token", "ts", "timestamp");

    /** A short number: a page or record number, or a short session ID (not a time in seconds). */
    private static final Pattern SHORT_NUMBER = Pattern.compile("[0-9]{1,8}");

    /** A parameter with a short number in a URL of a page: {@code ?sid=12}, {@code &amp;sid=13}. */
    private static final Pattern SHORT_NUMBER_PARAM =
            Pattern.compile("(?:&amp;|[?&])([A-Za-z_]++)=([0-9]{1,8})(?![0-9A-Za-z_.-])");

    /** How many such parameters of one page are read. */
    private static final int MAX_PAGE_PARAMS = 10_000;

    private static final Pattern SCHEME = Pattern.compile("^([a-zA-Z][a-zA-Z0-9+.-]*):");
    private static final Pattern PATH_SESSION =
            Pattern.compile(
                    ";(?:jsessionid|phpsessid|sid|sessionid|sessid)=[^/;?#]*",
                    Pattern.CASE_INSENSITIVE);
    private static final Pattern ABSOLUTE_AUTHORITY =
            Pattern.compile("^(?:[a-zA-Z][a-zA-Z0-9+.-]*:)?//([^/?#]*)");

    private final Set<String> droppedNames;

    /** Dropped names that are dropped only with a value that looks volatile. */
    private final Set<String> conditionalNames;

    /** Conditional names a page proved to name content: their short numbers are kept. */
    private final Set<String> contentNames = ConcurrentHashMap.newKeySet();

    public Canonicalizer() {
        this(Set.of());
    }

    /**
     * @param extraDroppedNames more parameter names to drop from the dedup key (for example the ZAP
     *     session and anti-CSRF token names), case-insensitive.
     */
    public Canonicalizer(Collection<String> extraDroppedNames) {
        Set<String> names = new HashSet<>(SESSION_NAMES);
        names.addAll(TOKEN_NAMES);
        for (String name : extraDroppedNames) {
            if (name != null && !name.isBlank()) {
                names.add(name.toLowerCase(Locale.ROOT));
            }
        }
        this.droppedNames = names;
        Set<String> conditional = new HashSet<>(CONTENT_LIKE_NAMES);
        for (String name : extraDroppedNames) {
            // A name the user gave (a ZAP session token) is a session token whatever its value.
            if (name != null) {
                conditional.remove(name.toLowerCase(Locale.ROOT));
            }
        }
        this.conditionalNames = conditional;
    }

    /** Thrown for a link that cannot be crawled, with the reason. */
    public static final class RejectedUrlException extends Exception {
        private static final long serialVersionUID = 1L;

        public RejectedUrlException(String reason) {
            super(reason);
        }
    }

    /**
     * Canonicalises an absolute URL.
     *
     * @throws RejectedUrlException if it is not an http(s) URL, has userinfo or cannot be parsed.
     */
    public CanonicalUrl canonicalize(String absoluteUrl) throws RejectedUrlException {
        return resolve(null, absoluteUrl);
    }

    /**
     * Resolves a reference (as found in a page) against the base URL and canonicalises it.
     *
     * @param base the base URL, may be {@code null} if the reference is absolute.
     * @param reference the reference.
     * @throws RejectedUrlException if the result cannot be crawled.
     */
    public CanonicalUrl resolve(CanonicalUrl base, String reference) throws RejectedUrlException {
        if (reference == null) {
            throw new RejectedUrlException("empty");
        }
        if (reference.length() > MAX_REFERENCE_LENGTH) {
            // No browser follows such a link; parsing it costs more than it is worth.
            throw new RejectedUrlException(TOO_LONG);
        }
        String ref = clean(reference);
        if (ref.isEmpty() && base == null) {
            throw new RejectedUrlException("empty");
        }
        Matcher scheme = SCHEME.matcher(ref);
        if (scheme.find()) {
            String s = scheme.group(1).toLowerCase(Locale.ROOT);
            if (!"http".equals(s) && !"https".equals(s)) {
                throw new RejectedUrlException("scheme");
            }
        } else if (base == null) {
            throw new RejectedUrlException("relative");
        }
        ref = slashes(ref);
        if (ref.startsWith("//")) {
            // Scheme-relative (also ///x and /\host, as browsers read them): another authority,
            // never a path on this host. Made absolute with the base's scheme before parsing.
            if (base == null) {
                throw new RejectedUrlException("relative");
            }
            int i = 0;
            while (i < ref.length() && ref.charAt(i) == '/') {
                i++;
            }
            ref = base.getScheme() + "://" + ref.substring(i);
        }
        rejectUserinfo(ref);
        ref = asciiHost(ref);
        URI uri;
        try {
            uri = toUri(base, ref);
        } catch (URIException | RuntimeException e) {
            throw new RejectedUrlException("malformed");
        }
        try {
            String s = uri.getScheme();
            if (s == null) {
                throw new RejectedUrlException("malformed");
            }
            s = s.toLowerCase(Locale.ROOT);
            if (!"http".equals(s) && !"https".equals(s)) {
                throw new RejectedUrlException("scheme");
            }
            if (uri.getRawUserinfo() != null) {
                throw new RejectedUrlException("userinfo");
            }
            String host = uri.getHost();
            if (host == null || host.isEmpty()) {
                throw new RejectedUrlException("malformed");
            }
            host = normaliseHost(host);
            int port = uri.getPort();
            if (port == 0 || port > 65535) {
                throw new RejectedUrlException("malformed");
            }
            if (("http".equals(s) && port == 80) || ("https".equals(s) && port == 443)) {
                port = -1;
            }
            char[] rawPath = uri.getRawPath();
            String path = rawPath == null ? "" : new String(rawPath);
            // Browsers read %2e as a dot in dot segments, so decode before removing them.
            path =
                    escapedComponent(
                            removeDotSegments(normalisePercent(path.isEmpty() ? "/" : path)));
            if (!path.startsWith("/")) {
                path = "/" + path;
            }
            char[] rawQuery = uri.getRawQuery();
            String query =
                    rawQuery == null
                            ? null
                            : escapedComponent(normalisePercent(new String(rawQuery)));
            if (query != null && query.isEmpty()) {
                query = null;
            }
            char[] rawFragment = uri.getRawFragment();
            String route = null;
            if (rawFragment != null) {
                String f = new String(rawFragment);
                if (f.startsWith("/") || f.startsWith("!")) {
                    route = escapedComponent(normalisePercent(f));
                }
            }
            List<CanonicalUrl.Param> params = parseQuery(query);
            String origin = s + "://" + host + (port == -1 ? "" : ":" + port);
            String dedup = origin + PATH_SESSION.matcher(path).replaceAll("");
            String dedupQuery = dedupQuery(params);
            if (!dedupQuery.isEmpty()) {
                dedup += "?" + dedupQuery;
            }
            if (route != null) {
                dedup += "#" + route;
            }
            return new CanonicalUrl(s, host, port, path, query, route, dedup, params);
        } catch (URIException e) {
            throw new RejectedUrlException("malformed");
        }
    }

    /**
     * Tells whether a parameter with this name may be dropped from the dedup key: for some names
     * only with some values, see {@link #isDropped(String, String)}.
     */
    public boolean isDropped(String paramName) {
        return droppedNames.contains(paramName.toLowerCase(Locale.ROOT));
    }

    /** Tells whether the parameter is dropped from the dedup key. */
    public boolean isDropped(String paramName, String value) {
        String name = paramName.toLowerCase(Locale.ROOT);
        if (!droppedNames.contains(name)) {
            return false;
        }
        if (!conditionalNames.contains(name)) {
            return true;
        }
        if (!looksVolatile(value)) {
            return false;
        }
        // A short number of a name a page proved to name content is kept.
        return !(value != null
                && contentNames.contains(name)
                && SHORT_NUMBER.matcher(value).matches());
    }

    /**
     * Reads a page for proof that a name of {@link #CONTENT_LIKE_NAMES} names content: two
     * different short numbers as its value in the URLs of one page, as in a listing that links
     * {@code ?sid=1} and {@code ?sid=2}. A session ID handed out on each visit has one value in a
     * page, the one of that visit, and stays dropped. From then on short numbers of the name are
     * kept in the dedup key, on every page of the crawl; long tokens, IDs, dates and the names ZAP
     * was given as session tokens stay dropped.
     *
     * @param body the page as text, {@code null} for none.
     */
    public void notePage(String body) {
        if (body == null || body.isEmpty() || contentNames.containsAll(conditionalNames)) {
            return;
        }
        Map<String, String> firstValues = new HashMap<>();
        Matcher m = SHORT_NUMBER_PARAM.matcher(body);
        for (int i = 0; i < MAX_PAGE_PARAMS && m.find(); i++) {
            String name = m.group(1).toLowerCase(Locale.ROOT);
            if (!conditionalNames.contains(name) || contentNames.contains(name)) {
                continue;
            }
            String before = firstValues.putIfAbsent(name, m.group(2));
            if (before != null && !before.equals(m.group(2))) {
                contentNames.add(name);
            }
        }
    }

    /**
     * Anything but a word: a number, an ID, a date or time, a long token. A word or a slug ({@code
     * keynote}, {@code expired}, {@code day-two}) is content.
     */
    static boolean looksVolatile(String value) {
        return value == null
                || value.isEmpty()
                || value.length() >= 16
                || ValueClass.of(value) != null;
    }

    private String dedupQuery(List<CanonicalUrl.Param> params) {
        List<CanonicalUrl.Param> kept = new ArrayList<>();
        for (CanonicalUrl.Param p : params) {
            if (!isDropped(p.name(), p.value())) {
                kept.add(p);
            }
        }
        kept.sort(
                Comparator.comparing(CanonicalUrl.Param::name)
                        .thenComparing(CanonicalUrl.Param::value));
        StringBuilder sb = new StringBuilder();
        for (CanonicalUrl.Param p : kept) {
            if (sb.length() > 0) {
                sb.append('&');
            }
            sb.append(p.name()).append('=').append(p.value());
        }
        return sb.toString();
    }

    static List<CanonicalUrl.Param> parseQuery(String query) {
        List<CanonicalUrl.Param> params = new ArrayList<>();
        if (query == null) {
            return params;
        }
        for (String part : query.split("&")) {
            if (part.isEmpty()) {
                continue;
            }
            int eq = part.indexOf('=');
            if (eq < 0) {
                params.add(new CanonicalUrl.Param(part, ""));
            } else {
                params.add(new CanonicalUrl.Param(part.substring(0, eq), part.substring(eq + 1)));
            }
        }
        return params;
    }

    private static URI toUri(CanonicalUrl base, String ref) throws URIException {
        URI baseUri = base == null ? null : new URI(base.getRequestUrl(), true);
        try {
            return baseUri == null ? new URI(ref, true) : new URI(baseUri, ref, true);
        } catch (URIException e) {
            // A character a URL may not hold as it is (a space, [ ], { }, |, a letter outside
            // ASCII). Read as a browser reads it: those are escaped and the escapes the reference
            // already has are kept. Escaping the whole reference again turned q=a%20b into
            // q=a%2520b whenever another parameter was written filter[status]=open.
            String escaped = escapedAsABrowserDoes(ref);
            try {
                return baseUri == null ? new URI(escaped, true) : new URI(baseUri, escaped, true);
            } catch (URIException again) {
                return baseUri == null ? new URI(ref, false) : new URI(baseUri, ref, false);
            }
        }
    }

    /**
     * The reference with the characters a URL may not hold escaped, after its authority: blanks,
     * controls, {@code " < > \ ^ ` { | } [ ]} and whatever is not ASCII (as UTF-8). An escape it
     * already has is kept; a percent sign that starts none is escaped itself.
     */
    static String escapedAsABrowserDoes(String ref) {
        int from = 0;
        int scheme = ref.indexOf("://");
        if (ref.startsWith("//")) {
            from = 2;
        } else if (scheme > 0 && ref.substring(0, scheme).matches("[A-Za-z][A-Za-z0-9+.-]*")) {
            from = scheme + 3;
        }
        if (from > 0) {
            // The authority is left as it is: [::1] is a host.
            while (from < ref.length() && "/?#".indexOf(ref.charAt(from)) < 0) {
                from++;
            }
        }
        StringBuilder out = new StringBuilder(ref.length() + 16);
        out.append(ref, 0, from);
        escape(ref, from, out);
        return out.toString();
    }

    /**
     * A path, query or route of a canonical address with what a URL may not hold escaped, as {@link
     * #escapedAsABrowserDoes(String)} escapes it. A URI parsed leniently can keep a blank or a
     * control in them; written so, the address read again was another one ({@code #// ## } lost its
     * last space), and one route had two keys.
     */
    static String escapedComponent(String component) {
        for (int i = 0; i < component.length(); i++) {
            char c = component.charAt(i);
            if (c <= ' ' || c >= 0x7f || "\"<>\\^`{|}[]".indexOf(c) >= 0) {
                StringBuilder out = new StringBuilder(component.length() + 16);
                out.append(component, 0, i);
                escape(component, i, out);
                return out.toString();
            }
        }
        return component;
    }

    private static void escape(String ref, int from, StringBuilder out) {
        for (int i = from; i < ref.length(); ) {
            int c = ref.codePointAt(i);
            int width = Character.charCount(c);
            if (c == '%') {
                boolean escape =
                        i + 2 < ref.length()
                                && Character.digit(ref.charAt(i + 1), 16) >= 0
                                && Character.digit(ref.charAt(i + 2), 16) >= 0;
                out.append(escape ? "%" : "%25");
            } else if (c <= ' ' || c >= 0x7f || "\"<>\\^`{|}[]".indexOf(c) >= 0) {
                byte[] bytes =
                        new String(Character.toChars(c))
                                .getBytes(java.nio.charset.StandardCharsets.UTF_8);
                for (byte b : bytes) {
                    out.append('%')
                            .append(Character.toUpperCase(Character.forDigit((b >> 4) & 0xf, 16)))
                            .append(Character.toUpperCase(Character.forDigit(b & 0xf, 16)));
                }
            } else {
                out.appendCodePoint(c);
            }
            i += width;
        }
    }

    /**
     * Removes what browsers strip from links: leading/trailing spaces and controls, tabs, CR/LF.
     */
    private static String clean(String reference) {
        StringBuilder sb = new StringBuilder(reference.length());
        for (int i = 0; i < reference.length(); i++) {
            char c = reference.charAt(i);
            if (c == '\t' || c == '\n' || c == '\r') {
                continue;
            }
            sb.append(c);
        }
        int start = 0;
        int end = sb.length();
        while (start < end && sb.charAt(start) <= ' ') {
            start++;
        }
        while (end > start && sb.charAt(end - 1) <= ' ') {
            end--;
        }
        return sb.substring(start, end);
    }

    /** Browsers read a backslash as a slash in http(s) URLs (before the query). */
    private static String slashes(String ref) {
        int q = ref.indexOf('?');
        int h = ref.indexOf('#');
        int stop = ref.length();
        if (q >= 0) {
            stop = q;
        }
        if (h >= 0 && h < stop) {
            stop = h;
        }
        return ref.substring(0, stop).replace('\\', '/') + ref.substring(stop);
    }

    private static void rejectUserinfo(String ref) throws RejectedUrlException {
        Matcher m = ABSOLUTE_AUTHORITY.matcher(ref);
        if (m.find() && m.group(1).indexOf('@') >= 0) {
            throw new RejectedUrlException("userinfo");
        }
    }

    private static String asciiHost(String ref) throws RejectedUrlException {
        Matcher m = ABSOLUTE_AUTHORITY.matcher(ref);
        if (!m.find()) {
            return ref;
        }
        String authority = m.group(1);
        boolean ascii = authority.chars().allMatch(c -> c < 128);
        if (ascii) {
            return ref;
        }
        String host = authority;
        String port = "";
        int colon = authority.lastIndexOf(':');
        if (colon >= 0 && authority.indexOf(']') < colon) {
            host = authority.substring(0, colon);
            port = authority.substring(colon);
        }
        try {
            host = IDN.toASCII(host, IDN.ALLOW_UNASSIGNED);
        } catch (IllegalArgumentException e) {
            throw new RejectedUrlException("host");
        }
        return ref.substring(0, m.start(1)) + host + port + ref.substring(m.end(1));
    }

    /** A bracketed IPv6 address, possibly ending in an IPv4 address or with a zone. */
    private static final Pattern IPV6_LITERAL =
            Pattern.compile(
                    "\\[[0-9a-f:]{2,39}(?:[0-9]{1,3}(?:\\.[0-9]{1,3}){3})?(?:%25[\\w.~-]+)?]");

    private static String normaliseHost(String host) throws RejectedUrlException {
        String h = host.toLowerCase(Locale.ROOT);
        while (h.endsWith(".")) {
            h = h.substring(0, h.length() - 1);
        }
        if (h.isEmpty()) {
            throw new RejectedUrlException("host");
        }
        if (h.startsWith("[")) {
            // An IPv6 literal, whole: "[s" was taken for a host, and the address the crawl
            // recorded could not be read again or sent.
            if (!IPV6_LITERAL.matcher(h).matches()) {
                throw new RejectedUrlException("host");
            }
            return h;
        }
        if (!hostCharacters(h)) {
            throw new RejectedUrlException("host");
        }
        try {
            h = IDN.toASCII(h, IDN.ALLOW_UNASSIGNED).toLowerCase(Locale.ROOT);
        } catch (IllegalArgumentException e) {
            throw new RejectedUrlException("host");
        }
        // IDN writes some letters as other characters: U+037A and Arabic presentation forms
        // as a space. Such a host would be refused when the address is read again.
        if (!hostCharacters(h)) {
            throw new RejectedUrlException("host");
        }
        return h;
    }

    /** Whether a host holds only letters, digits, '-', '.' and '_'. */
    private static boolean hostCharacters(String host) {
        for (int i = 0; i < host.length(); i++) {
            char c = host.charAt(i);
            if (!(Character.isLetterOrDigit(c) || c == '-' || c == '.' || c == '_')) {
                return false;
            }
        }
        return true;
    }

    /**
     * RFC 3986 section 5.2.4, linear: the input is read through an index (never copied or shifted)
     * and the output only grows or loses its last segment.
     */
    static String removeDotSegments(String path) {
        StringBuilder output = new StringBuilder(path.length());
        int i = 0;
        int n = path.length();
        // A "/" put back in front of the rest (rules for "/." and "/.." at the end).
        boolean slash = false;
        while (i < n || slash) {
            if (slash) {
                // The rest is "/" + path[i..]: as rule E for its first segment.
                slash = false;
                int next = path.indexOf('/', i);
                if (next < 0) {
                    next = n;
                }
                output.append('/').append(path, i, next);
                i = next;
                continue;
            }
            if (path.startsWith("../", i)) {
                i += 3;
            } else if (path.startsWith("./", i)) {
                i += 2;
            } else if (path.startsWith("/./", i)) {
                i += 2;
            } else if (i + 2 == n && path.startsWith("/.", i)) {
                i = n;
                slash = true;
            } else if (path.startsWith("/../", i)) {
                i += 3;
                removeLastSegment(output);
            } else if (i + 3 == n && path.startsWith("/..", i)) {
                i = n;
                removeLastSegment(output);
                slash = true;
            } else if ((i + 1 == n && path.charAt(i) == '.')
                    || (i + 2 == n && path.startsWith("..", i))) {
                i = n;
            } else {
                int start = path.charAt(i) == '/' ? i + 1 : i;
                int next = path.indexOf('/', start);
                if (next < 0) {
                    next = n;
                }
                output.append(path, i, next);
                i = next;
            }
        }
        return output.toString();
    }

    /** References longer than this are not followed (a gap records them). */
    static final int MAX_REFERENCE_LENGTH = 8192;

    static final String TOO_LONG = "reference too long";

    private static void removeLastSegment(StringBuilder output) {
        int idx = output.lastIndexOf("/");
        output.setLength(idx < 0 ? 0 : idx);
    }

    /**
     * Decodes percent-encoded unreserved characters and upper-cases the other escapes. A percent
     * sign that escapes nothing is written {@code %25}: left as it is, it could start an escape
     * with what decoding puts after it ({@code %%37} became {@code %7}, which is {@code w}), and
     * the address sent would not be the one the page names.
     */
    static String normalisePercent(String s) {
        if (s.indexOf('%') < 0) {
            return s;
        }
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '%' && i + 2 < s.length() && hex(s.charAt(i + 1)) && hex(s.charAt(i + 2))) {
                int v = Integer.parseInt(s.substring(i + 1, i + 3), 16);
                char d = (char) v;
                if ((d >= 'A' && d <= 'Z')
                        || (d >= 'a' && d <= 'z')
                        || (d >= '0' && d <= '9')
                        || d == '-'
                        || d == '.'
                        || d == '_'
                        || d == '~') {
                    sb.append(d);
                } else {
                    sb.append('%').append(s.substring(i + 1, i + 3).toUpperCase(Locale.ROOT));
                }
                i += 2;
            } else if (c == '%') {
                sb.append("%25");
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private static boolean hex(char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }
}
