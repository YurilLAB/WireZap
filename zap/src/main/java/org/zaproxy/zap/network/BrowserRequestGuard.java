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
package org.zaproxy.zap.network;

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.apache.commons.configuration.Configuration;
import org.apache.commons.httpclient.URI;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.zaproxy.zap.utils.Stats;

/**
 * Keeps the browsers that an active scan starts from requesting the URLs the scan excludes.
 *
 * <p>A scan rule such as PTK's (230000) starts a browser whose requests reach a ZAP server, which
 * sends them with the active scan's own {@code HttpSender}, signed in as the scan's user. The
 * Client Spider that drives the browser sends URLs outside the scan's context on as third-party
 * resources, so the browser could follow an excluded sign-out link and end the user's session for
 * the rest of the scan.
 *
 * <p>The guard refuses a request that reached a ZAP server (its request header has a local address)
 * when the scan excludes its URL as sent, or an equivalent form of it: the form RFC 3986 section
 * 6.2.2 normalizes (case of the scheme and host, default port, percent-encoded unreserved
 * characters, dot segments), and that form without path parameters such as {@code ;jsessionid=1}
 * (servlet containers ignore them, so {@code /a/..;/sign-out} reaches {@code /sign-out}). Nothing
 * is sent for a refused request: {@link #check(HttpMessage)} throws {@link
 * RefusedRequestException}, which the ZAP server answers with an error page. Requests that the scan
 * rules build themselves have no local address and are not checked.
 *
 * <p>The guard is on by default; {@code -config wirezap.ascan.browserExclusions=false} turns it
 * off. The statistic {@link #STATS_REFUSED} counts the refused requests.
 */
public final class BrowserRequestGuard {

    /** The configuration key that turns the guard on or off, {@code true} by default. */
    public static final String ENABLED_KEY = "wirezap.ascan.browserExclusions";

    /** The statistic that counts the requests refused. */
    public static final String STATS_REFUSED = "stats.wirezap.ascan.browserExclusions.refused";

    /** How many different URLs each guard names in the log. */
    static final int MAX_LOGGED = 20;

    private static final Logger LOGGER = LogManager.getLogger(BrowserRequestGuard.class);

    private static final Pattern PARTS =
            Pattern.compile(
                    "([A-Za-z][A-Za-z0-9+.-]*):(?://([^/?#]*))?([^?#]*)(\\?[^#]*)?(?:#.*)?",
                    Pattern.DOTALL);

    private static final Pattern PERCENT = Pattern.compile("%([0-9A-Fa-f]{2})");

    private final Predicate<String> excluded;
    private final Set<String> logged = ConcurrentHashMap.newKeySet();
    private final AtomicLong refused = new AtomicLong();

    BrowserRequestGuard(Predicate<String> excluded) {
        this.excluded = excluded;
    }

    /**
     * Creates a guard for an active scan, unless the configuration turns it off.
     *
     * @param config the scan's configuration, might be {@code null}.
     * @param excluded tells whether the scan excludes a URL.
     * @return the guard, or {@code null} if the configuration turns it off.
     */
    public static BrowserRequestGuard create(Configuration config, Predicate<String> excluded) {
        boolean enabled = true;
        if (config != null) {
            try {
                enabled = config.getBoolean(ENABLED_KEY, true);
            } catch (RuntimeException e) {
                LOGGER.warn("Keeping scan browsers from excluded URLs: {}", e.getMessage());
            }
        }
        return enabled ? new BrowserRequestGuard(excluded) : null;
    }

    /**
     * Checks a request before it is sent.
     *
     * @param message the message with the request.
     * @throws RefusedRequestException if the request came through a ZAP server and the scan
     *     excludes its URL.
     */
    public void check(HttpMessage message) throws RefusedRequestException {
        HttpRequestHeader header = message.getRequestHeader();
        if (header.getLocalAddress() == null) {
            return;
        }
        URI uri = header.getURI();
        if (uri == null) {
            return;
        }
        String url = uri.toString();
        if (!isExcluded(url)) {
            return;
        }
        refused.incrementAndGet();
        Stats.incCounter(STATS_REFUSED);
        if (logged.size() < MAX_LOGGED && logged.add(url)) {
            LOGGER.info(
                    "Kept a browser the active scan started from a URL the scan excludes: {} {}",
                    header.getMethod(),
                    url);
        }
        throw new RefusedRequestException(url);
    }

    /**
     * Gets the number of requests this guard refused.
     *
     * @return the number of requests refused.
     */
    public long getRefused() {
        return refused.get();
    }

    boolean isExcluded(String url) {
        for (String form : forms(url)) {
            if (excluded.test(form)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Gets the URL as sent, its RFC 3986 normal form and that form without path parameters, each
     * once.
     */
    static List<String> forms(String url) {
        Set<String> forms = new LinkedHashSet<>();
        forms.add(url);
        forms.add(normalize(url, false));
        forms.add(normalize(url, true));
        return new ArrayList<>(forms);
    }

    static String normalize(String url, boolean withoutParameters) {
        Matcher parts = PARTS.matcher(url);
        if (!parts.matches()) {
            return url;
        }
        String scheme = parts.group(1).toLowerCase(Locale.ROOT);
        String authority = parts.group(2);
        String path = percent(parts.group(3));
        String query = parts.group(4);
        if (withoutParameters) {
            path = withoutParameters(path);
        }
        path = removeDotSegments(path);
        StringBuilder normal = new StringBuilder(url.length()).append(scheme).append(':');
        if (authority != null) {
            normal.append("//").append(authority(scheme, authority));
            if (path.isEmpty()) {
                path = "/";
            }
        }
        normal.append(path);
        if (query != null) {
            normal.append(percent(query));
        }
        return normal.toString();
    }

    private static String authority(String scheme, String authority) {
        int at = authority.lastIndexOf('@');
        String userInfo = at < 0 ? "" : authority.substring(0, at + 1);
        String hostPort = authority.substring(at + 1);
        int bracket = hostPort.lastIndexOf(']');
        int colon = hostPort.lastIndexOf(':');
        String host = hostPort;
        String port = null;
        if (colon > bracket) {
            host = hostPort.substring(0, colon);
            port = hostPort.substring(colon + 1);
        }
        StringBuilder normal =
                new StringBuilder(authority.length())
                        .append(userInfo)
                        .append(percent(host).toLowerCase(Locale.ROOT));
        if (port != null && !port.isEmpty()) {
            if (port.chars().allMatch(c -> c >= '0' && c <= '9')) {
                port = port.replaceFirst("^0+(?=.)", "");
            }
            if (!port.equals(defaultPort(scheme))) {
                normal.append(':').append(port);
            }
        }
        return normal.toString();
    }

    private static String defaultPort(String scheme) {
        switch (scheme) {
            case "http":
            case "ws":
                return "80";
            case "https":
            case "wss":
                return "443";
            default:
                return null;
        }
    }

    /** Decodes percent-encoded unreserved characters and writes the others in upper case. */
    static String percent(String text) {
        if (text.indexOf('%') < 0) {
            return text;
        }
        Matcher matcher = PERCENT.matcher(text);
        StringBuilder normal = new StringBuilder(text.length());
        while (matcher.find()) {
            char c = (char) Integer.parseInt(matcher.group(1), 16);
            boolean unreserved =
                    (c >= 'A' && c <= 'Z')
                            || (c >= 'a' && c <= 'z')
                            || (c >= '0' && c <= '9')
                            || c == '-'
                            || c == '.'
                            || c == '_'
                            || c == '~';
            String replacement =
                    unreserved
                            ? String.valueOf(c)
                            : "%" + matcher.group(1).toUpperCase(Locale.ROOT);
            matcher.appendReplacement(normal, Matcher.quoteReplacement(replacement));
        }
        matcher.appendTail(normal);
        return normal.toString();
    }

    private static String withoutParameters(String path) {
        if (path.indexOf(';') < 0) {
            return path;
        }
        String[] segments = path.split("/", -1);
        for (int i = 0; i < segments.length; i++) {
            int semicolon = segments[i].indexOf(';');
            if (semicolon >= 0) {
                segments[i] = segments[i].substring(0, semicolon);
            }
        }
        return String.join("/", segments);
    }

    /** Removes the dot segments of a path, as RFC 3986 section 5.2.4 does. */
    static String removeDotSegments(String path) {
        String input = path;
        StringBuilder output = new StringBuilder(path.length());
        while (!input.isEmpty()) {
            if (input.startsWith("../")) {
                input = input.substring(3);
            } else if (input.startsWith("./")) {
                input = input.substring(2);
            } else if (input.startsWith("/./")) {
                input = input.substring(2);
            } else if (input.equals("/.")) {
                input = "/";
            } else if (input.startsWith("/../")) {
                input = input.substring(3);
                removeLastSegment(output);
            } else if (input.equals("/..")) {
                input = "/";
                removeLastSegment(output);
            } else if (input.equals(".") || input.equals("..")) {
                input = "";
            } else {
                int next = input.indexOf('/', input.startsWith("/") ? 1 : 0);
                if (next < 0) {
                    next = input.length();
                }
                output.append(input, 0, next);
                input = input.substring(next);
            }
        }
        return output.toString();
    }

    private static void removeLastSegment(StringBuilder output) {
        int slash = output.lastIndexOf("/");
        output.setLength(Math.max(slash, 0));
    }

    /** Thrown when a guard refuses a request: nothing was sent. */
    public static final class RefusedRequestException extends IOException {

        private static final long serialVersionUID = 1L;

        private final String url;

        RefusedRequestException(String url) {
            super("WireZap did not send this request: the active scan excludes " + url);
            this.url = url;
        }

        /**
         * Gets the URL of the request refused.
         *
         * @return the URL.
         */
        public String getUrl() {
            return url;
        }
    }
}
