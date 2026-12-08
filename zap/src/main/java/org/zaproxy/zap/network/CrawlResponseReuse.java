/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The ZAP Development Team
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

import java.text.MessageFormat;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.BooleanSupplier;
import java.util.function.IntSupplier;
import java.util.function.LongSupplier;
import java.util.function.Supplier;
import org.apache.commons.configuration.FileConfiguration;
import org.apache.commons.httpclient.URI;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.OptionsParam;
import org.parosproxy.paros.model.Session;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpHeaderField;
import org.parosproxy.paros.network.HttpMalformedHeaderException;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpResponseHeader;
import org.parosproxy.paros.network.HttpSender;
import org.zaproxy.zap.utils.Stats;

/**
 * A shared inventory of the responses the spiders have received in the current session.
 *
 * <p>Browser spiders reload a page to reset its state before each action, browser extensions read a
 * page again after it loads, and the Traditional Spider asks for its starting page more than once.
 * When a spider sends a {@code GET} that matches one it had answered moments earlier, with the same
 * URL, cookies, credentials and {@code Vary} request headers, this inventory answers it with that
 * response instead of asking the target again.
 *
 * <p>Only the Traditional, AJAX and Client spiders are answered from the inventory, and each only
 * with the responses it received itself. A browser's document request ({@code Sec-Fetch-Dest:
 * document}) is answered only with the response to an earlier document request. The first request
 * of each kind for a page still reaches the target, so the page's evidence from that spider, such
 * as a browser's document request, is not replaced by a response to another kind of request. A
 * request that can change the server state, a response that sets a cookie, and a change of session
 * all remove the affected entries, whichever component sent them. A response is reused for at most
 * {@link #MAX_AGE_KEY} seconds after it was received. The inventory keeps responses marked {@code
 * no-store} or {@code no-cache} as well: they are already recorded in the session, and a crawler
 * that reloads a page to reset it needs the document, not a newer one. Each reused exchange carries
 * an {@code Age} header, a note and is not marked as received from the target host.
 *
 * @since 2.18.0
 */
public final class CrawlResponseReuse {

    /** The configuration key with the longest reuse in seconds; zero or less disables reuse. */
    public static final String MAX_AGE_KEY = "wirezap.crawl.reuse.maxAge";

    /** The default longest reuse, in seconds. */
    public static final int DEFAULT_MAX_AGE_SECONDS = 60;

    static final String STATS_SERVED = "stats.wirezap.crawl.reuse.served";
    static final String STATS_STORED = "stats.wirezap.crawl.reuse.stored";
    static final String STATS_INVALIDATED = "stats.wirezap.crawl.reuse.invalidated";

    static final int MAX_ENTRIES = 2048;
    static final long MAX_TOTAL_BYTES = 64L * 1024 * 1024;
    static final int MAX_BODY_BYTES = 2 * 1024 * 1024;

    private static final String NOTE_KEY = "wirezap.crawl.reuse.note";
    private static final String NOTE_FALLBACK =
            "WireZap reused the response received at {0} for an identical crawl request ({1} s old).";

    private static final Set<Integer> CRAWL_INITIATORS =
            Set.of(
                    HttpSender.SPIDER_INITIATOR,
                    HttpSender.AJAX_SPIDER_INITIATOR,
                    HttpSender.CLIENT_SPIDER_INITIATOR);
    private static final Set<String> SAFE_METHODS = Set.of("GET", "HEAD", "OPTIONS", "TRACE");
    private static final List<String> CONDITIONAL_HEADERS =
            List.of(
                    "If-Match",
                    "If-None-Match",
                    "If-Modified-Since",
                    "If-Unmodified-Since",
                    "If-Range",
                    "Range",
                    "Upgrade");

    private static final Logger LOGGER = LogManager.getLogger(CrawlResponseReuse.class);

    private static final CrawlResponseReuse INSTANCE =
            new CrawlResponseReuse(
                    System::currentTimeMillis,
                    CrawlResponseReuse::configuredMaxAge,
                    CrawlResponseReuse::currentSession);

    private final LongSupplier clock;
    private final IntSupplier maxAge;
    private final Supplier<Object> session;

    /**
     * Keyed by initiator, method, URL and credentials; each key holds its {@code Vary} variants.
     */
    private final LinkedHashMap<String, List<Entry>> entries = new LinkedHashMap<>();

    private Object entriesSession;
    private int entryCount;
    private long totalBytes;

    CrawlResponseReuse(LongSupplier clock, IntSupplier maxAge, Supplier<Object> session) {
        this.clock = clock;
        this.maxAge = maxAge;
        this.session = session;
    }

    /**
     * Gets the inventory shared by all senders.
     *
     * @return the inventory, never {@code null}.
     */
    public static CrawlResponseReuse getInstance() {
        return INSTANCE;
    }

    /**
     * Prepares a message about to be sent.
     *
     * <p>A request with a method that can change the server state removes the entries for its host.
     * A crawl {@code GET} that can be answered from, or added to, the inventory returns a request
     * to pass to {@link #serve(Request, HttpMessage)} and {@link #afterSend(Request, HttpMessage)}.
     *
     * @param initiator the initiator of the sender.
     * @param message the message, might be {@code null}.
     * @param plainState whether the sender adds no cookies or credentials of its own, that is, no
     *     user and no global HTTP state; only asked for a crawl {@code GET}.
     * @return the crawl request, or {@code null} if the message is not eligible.
     */
    public Request beforeSend(int initiator, HttpMessage message, BooleanSupplier plainState) {
        if (message == null) {
            return null;
        }
        HttpRequestHeader header = message.getRequestHeader();
        String method = header.getMethod();
        if (method == null || !SAFE_METHODS.contains(method.toUpperCase(Locale.ROOT))) {
            invalidateHost(hostOf(header), null);
            return null;
        }
        if (!CRAWL_INITIATORS.contains(initiator)
                || !HttpRequestHeader.GET.equals(method)
                || message.getRequestBody().length() != 0
                || CONDITIONAL_HEADERS.stream().anyMatch(name -> header.getHeader(name) != null)
                || hasRequestDirective(header, "no-store")) {
            return null;
        }
        String host = hostOf(header);
        if (host == null || maxAge.getAsInt() <= 0 || !plainState.getAsBoolean()) {
            return null;
        }
        String uri = header.getURI().toString();
        // Copy the fields now: the sender's listeners can change the header while it is sent.
        Map<String, List<String>> fields = fields(header);
        String key =
                String.join(
                        "\n",
                        Integer.toString(initiator),
                        method,
                        comparableUri(header.getURI()),
                        String.join("\n", fields.getOrDefault(HttpHeader.COOKIE, List.of())),
                        String.join(
                                "\n", fields.getOrDefault(HttpHeader.AUTHORIZATION, List.of())));
        boolean servable =
                initiator == HttpSender.SPIDER_INITIATOR && hasOnlyDefaultCacheFields(header)
                        || !asksForFreshResponse(header);
        boolean document =
                fields.getOrDefault("sec-fetch-dest", List.of()).stream()
                        .anyMatch(value -> "document".equalsIgnoreCase(value));
        return new Request(key, uri, host, fields, servable, document);
    }

    /**
     * Answers the given crawl request from the inventory, if possible.
     *
     * @param request the request returned by {@link #beforeSend}, might be {@code null}.
     * @param message the message to complete with the stored response.
     * @return {@code true} if the message now has a reused response, {@code false} otherwise.
     */
    public boolean serve(Request request, HttpMessage message) {
        if (request == null || !request.servable) {
            return false;
        }
        Entry entry;
        long now = clock.getAsLong();
        synchronized (this) {
            checkSession();
            entry = find(request, now);
            if (entry == null) {
                return false;
            }
        }
        HttpResponseHeader responseHeader;
        try {
            responseHeader = new HttpResponseHeader(entry.header);
        } catch (HttpMalformedHeaderException e) {
            LOGGER.debug("Discarding an unreadable stored response: {}", e.getMessage());
            return false;
        }
        long age = entry.originAge + Math.max(0, (now - entry.receivedAt) / 1000);
        // RFC 9111, section 5.1: a cache sends Age with a stored response.
        responseHeader.setHeader("Age", Long.toString(age));
        message.setResponseHeader(responseHeader);
        // The body copies the bytes, so the stored entry stays unchanged.
        message.setResponseBody(entry.body);
        message.setTimeSentMillis(now);
        message.setTimeElapsedMillis(0);
        message.setResponseFromTargetHost(false);
        message.setNote(note(entry.receivedAt, age));
        Stats.incCounter(STATS_SERVED);
        return true;
    }

    /**
     * Updates the inventory with a message that was sent.
     *
     * <p>A response that sets a cookie removes the entries the cookie applies to. A complete
     * response to a crawl request is added to the inventory.
     *
     * @param request the request returned by {@link #beforeSend}, might be {@code null}.
     * @param message the message sent, might be {@code null}.
     */
    public void afterSend(Request request, HttpMessage message) {
        if (message == null) {
            return;
        }
        HttpRequestHeader requestHeader = message.getRequestHeader();
        HttpResponseHeader responseHeader = message.getResponseHeader();
        String method = requestHeader.getMethod();
        if (method == null || !SAFE_METHODS.contains(method.toUpperCase(Locale.ROOT))) {
            // Also drop what other crawlers stored while this request was in flight.
            invalidateHost(hostOf(requestHeader), null);
        }
        List<String> cookies = new ArrayList<>(responseHeader.getHeaderValues("Set-Cookie"));
        cookies.addAll(responseHeader.getHeaderValues("Set-Cookie2"));
        if (!cookies.isEmpty()) {
            invalidateHost(hostOf(requestHeader), cookieDomains(cookies));
            return;
        }
        if (request == null || !isReusable(request, message)) {
            return;
        }
        Entry entry =
                new Entry(
                        request,
                        varyValues(request.fields, responseHeader),
                        responseHeader.toString(),
                        message.getResponseBody().getBytes().clone(),
                        clock.getAsLong(),
                        originAge(responseHeader));
        synchronized (this) {
            checkSession();
            add(entry);
        }
        Stats.incCounter(STATS_STORED);
    }

    /** Removes every entry. */
    public synchronized void clear() {
        entries.clear();
        entryCount = 0;
        totalBytes = 0;
    }

    synchronized int size() {
        return entryCount;
    }

    /**
     * Tells whether a client asks to revalidate, as a browser reload or a script's {@code no-cache}
     * fetch does. RFC 9111 lets such a request store the fresh response, so it is recorded but
     * always sent to the target.
     */
    private static boolean asksForFreshResponse(HttpRequestHeader header) {
        return hasRequestDirective(header, "no-cache")
                || hasRequestDirective(header, "max-age=0")
                || header.getHeaderValues("Pragma").stream()
                        .anyMatch(value -> value.toLowerCase(Locale.ROOT).contains("no-cache"));
    }

    /**
     * Tells whether the request's cache fields are only those {@link
     * HttpRequestHeader#HttpRequestHeader(String, URI, String)} adds to every request ZAP builds.
     * They keep network caches out of the way; the Traditional Spider does not choose them to ask
     * for a newer copy.
     */
    private static boolean hasOnlyDefaultCacheFields(HttpRequestHeader header) {
        return isAbsentOrNoCache(header.getHeaderValues(HttpHeader.PRAGMA))
                && isAbsentOrNoCache(header.getHeaderValues(HttpHeader.CACHE_CONTROL));
    }

    private static boolean isAbsentOrNoCache(List<String> values) {
        return values.isEmpty()
                || values.size() == 1 && "no-cache".equalsIgnoreCase(values.get(0).trim());
    }

    private static boolean hasRequestDirective(HttpRequestHeader header, String wanted) {
        for (String value : header.getHeaderValues("Cache-Control")) {
            String directives = value.toLowerCase(Locale.ROOT).replace(" ", "");
            for (String directive : directives.split(",")) {
                if (wanted.equals(directive)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean isReusable(Request request, HttpMessage message) {
        HttpRequestHeader requestHeader = message.getRequestHeader();
        HttpResponseHeader header = message.getResponseHeader();
        if (!message.isResponseFromTargetHost()
                || header.getStatusCode() != 200
                || !HttpRequestHeader.GET.equals(requestHeader.getMethod())
                || !request.uri.equals(requestHeader.getURI().toString())) {
            return false;
        }
        String vary = header.getHeader("Vary");
        if (vary != null && vary.contains("*")) {
            return false;
        }
        String contentType = header.getHeader(HttpHeader.CONTENT_TYPE);
        if (contentType != null
                && contentType.toLowerCase(Locale.ROOT).startsWith("text/event-stream")) {
            return false;
        }
        int length = message.getResponseBody().length();
        if (length > MAX_BODY_BYTES) {
            return false;
        }
        // A body shorter than the announced length was cut off.
        String contentLength = header.getHeader(HttpHeader.CONTENT_LENGTH);
        if (contentLength != null) {
            try {
                return Long.parseLong(contentLength.trim()) == length;
            } catch (NumberFormatException e) {
                return false;
            }
        }
        return true;
    }

    private static Map<String, List<String>> fields(HttpHeader header) {
        Map<String, List<String>> fields = new TreeMap<>();
        for (HttpHeaderField field : header.getHeaders()) {
            fields.computeIfAbsent(
                            field.getName().toLowerCase(Locale.ROOT), name -> new ArrayList<>())
                    .add(field.getValue());
        }
        return fields;
    }

    private static Map<String, List<String>> varyValues(
            Map<String, List<String>> requestFields, HttpResponseHeader responseHeader) {
        Map<String, List<String>> values = new TreeMap<>();
        for (String vary : responseHeader.getHeaderValues("Vary")) {
            for (String name : vary.split(",")) {
                name = name.trim().toLowerCase(Locale.ROOT);
                if (!name.isEmpty()) {
                    values.put(name, requestFields.getOrDefault(name, List.of()));
                }
            }
        }
        return values;
    }

    private static long originAge(HttpResponseHeader header) {
        String age = header.getHeader("Age");
        if (age != null) {
            try {
                return Math.max(0, Long.parseLong(age.trim()));
            } catch (NumberFormatException e) {
                // Use the time in the inventory alone.
            }
        }
        return 0;
    }

    /**
     * Gets the form of the URI to compare: RFC 9110, section 4.2.3, treats the scheme and host
     * case, a default port and an empty path as equivalent.
     */
    static String comparableUri(URI uri) {
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        String host;
        String path;
        String query;
        try {
            host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
            path = uri.getRawPath() == null ? "" : new String(uri.getRawPath());
            query = uri.getRawQuery() == null ? null : new String(uri.getRawQuery());
        } catch (Exception e) {
            return uri.toString();
        }
        int port = uri.getPort();
        boolean defaultPort =
                port == -1
                        || port == 80 && "http".equals(scheme)
                        || port == 443 && "https".equals(scheme);
        StringBuilder comparable = new StringBuilder(scheme).append("://").append(host);
        if (!defaultPort) {
            comparable.append(':').append(port);
        }
        comparable.append(path.isEmpty() ? "/" : path);
        if (query != null) {
            comparable.append('?').append(query);
        }
        return comparable.toString();
    }

    private static String hostOf(HttpRequestHeader header) {
        try {
            URI uri = header.getURI();
            String host = uri == null ? null : uri.getHost();
            return host == null || host.isEmpty() ? null : host.toLowerCase(Locale.ROOT);
        } catch (Exception e) {
            return null;
        }
    }

    private static List<String> cookieDomains(List<String> cookies) {
        List<String> domains = new ArrayList<>();
        for (String cookie : cookies) {
            for (String attribute : cookie.split(";")) {
                String[] pair = attribute.split("=", 2);
                if (pair.length == 2 && "domain".equalsIgnoreCase(pair[0].trim())) {
                    String domain = pair[1].trim().toLowerCase(Locale.ROOT);
                    while (domain.startsWith(".")) {
                        domain = domain.substring(1);
                    }
                    if (!domain.isEmpty()) {
                        domains.add(domain);
                    }
                }
            }
        }
        return domains;
    }

    private void invalidateHost(String host, List<String> domains) {
        if (host == null && (domains == null || domains.isEmpty())) {
            return;
        }
        int removed = 0;
        synchronized (this) {
            if (entries.isEmpty()) {
                return;
            }
            Iterator<List<Entry>> keys = entries.values().iterator();
            while (keys.hasNext()) {
                List<Entry> variants = keys.next();
                if (!variants.isEmpty() && appliesTo(variants.get(0).host, host, domains)) {
                    for (Entry entry : variants) {
                        totalBytes -= entry.size;
                    }
                    entryCount -= variants.size();
                    removed += variants.size();
                    keys.remove();
                }
            }
        }
        if (removed > 0) {
            Stats.incCounter(STATS_INVALIDATED, removed);
        }
    }

    private static boolean appliesTo(String entryHost, String host, List<String> domains) {
        if (entryHost.equals(host)) {
            return true;
        }
        if (domains != null) {
            for (String domain : domains) {
                if (entryHost.equals(domain) || entryHost.endsWith("." + domain)) {
                    return true;
                }
            }
        }
        return false;
    }

    private void checkSession() {
        Object current = session.get();
        if (!Objects.equals(current, entriesSession)) {
            clear();
            entriesSession = current;
        }
    }

    private Entry find(Request request, long now) {
        List<Entry> variants = entries.get(request.key);
        if (variants == null) {
            return null;
        }
        long limit = maxAge.getAsInt() * 1000L;
        Entry match = null;
        Iterator<Entry> iterator = variants.iterator();
        while (iterator.hasNext()) {
            Entry entry = iterator.next();
            if (now - entry.receivedAt >= limit || now < entry.receivedAt) {
                iterator.remove();
                entryCount--;
                totalBytes -= entry.size;
            } else if (match == null
                    && (entry.document || !request.document)
                    && entry.matches(request.fields)) {
                match = entry;
            }
        }
        if (variants.isEmpty()) {
            entries.remove(request.key);
        }
        return match;
    }

    private void add(Entry entry) {
        List<Entry> variants = entries.computeIfAbsent(entry.key, key -> new ArrayList<>());
        Iterator<Entry> iterator = variants.iterator();
        while (iterator.hasNext()) {
            Entry existing = iterator.next();
            if (existing.vary.equals(entry.vary)) {
                iterator.remove();
                entryCount--;
                totalBytes -= existing.size;
            }
        }
        variants.add(entry);
        entryCount++;
        totalBytes += entry.size;
        Iterator<Map.Entry<String, List<Entry>>> oldest = entries.entrySet().iterator();
        while ((entryCount > MAX_ENTRIES || totalBytes > MAX_TOTAL_BYTES) && oldest.hasNext()) {
            Map.Entry<String, List<Entry>> next = oldest.next();
            for (Entry evicted : next.getValue()) {
                totalBytes -= evicted.size;
            }
            entryCount -= next.getValue().size();
            oldest.remove();
        }
    }

    private static String note(long receivedAt, long age) {
        String time = Instant.ofEpochMilli(receivedAt).truncatedTo(ChronoUnit.SECONDS).toString();
        String pattern = NOTE_FALLBACK;
        if (Constant.messages != null && Constant.messages.containsKey(NOTE_KEY)) {
            pattern = Constant.messages.getString(NOTE_KEY);
        }
        return MessageFormat.format(pattern, time, Long.toString(age));
    }

    private static int configuredMaxAge() {
        try {
            OptionsParam options = Model.getSingleton().getOptionsParam();
            FileConfiguration config = options == null ? null : options.getConfig();
            return config == null
                    ? DEFAULT_MAX_AGE_SECONDS
                    : config.getInt(MAX_AGE_KEY, DEFAULT_MAX_AGE_SECONDS);
        } catch (RuntimeException e) {
            LOGGER.warn("Unreadable {}, using {} seconds.", MAX_AGE_KEY, DEFAULT_MAX_AGE_SECONDS);
            return DEFAULT_MAX_AGE_SECONDS;
        }
    }

    private static Object currentSession() {
        Session current = Model.getSingleton().getSession();
        // Opening a session file loads it into the same object, with the file's ID.
        return new SessionKey(current, current.getSessionId());
    }

    /** Equal while the same session object holds the same session. */
    private record SessionKey(Session session, long id) {}

    /** A crawl {@code GET} that may be answered from, or added to, the inventory. */
    public static final class Request {
        private final String key;
        private final String uri;
        private final String host;
        private final Map<String, List<String>> fields;
        private final boolean servable;
        private final boolean document;

        private Request(
                String key,
                String uri,
                String host,
                Map<String, List<String>> fields,
                boolean servable,
                boolean document) {
            this.key = key;
            this.uri = uri;
            this.host = host;
            this.fields = fields;
            this.servable = servable;
            this.document = document;
        }
    }

    private static final class Entry {
        private final String key;
        private final String host;
        private final Map<String, List<String>> vary;
        private final String header;
        private final byte[] body;
        private final long receivedAt;
        private final long originAge;
        private final long size;

        /** Whether a document request received it; only such an entry answers one. */
        private final boolean document;

        private Entry(
                Request request,
                Map<String, List<String>> vary,
                String header,
                byte[] body,
                long receivedAt,
                long originAge) {
            this.key = request.key;
            this.host = request.host;
            this.vary = vary;
            this.header = header;
            this.body = body;
            this.receivedAt = receivedAt;
            this.originAge = originAge;
            this.size = (long) header.length() + body.length + request.key.length();
            this.document = request.document;
        }

        private boolean matches(Map<String, List<String>> requestFields) {
            for (Map.Entry<String, List<String>> field : vary.entrySet()) {
                if (!field.getValue()
                        .equals(requestFields.getOrDefault(field.getKey(), List.of()))) {
                    return false;
                }
            }
            return true;
        }
    }
}
