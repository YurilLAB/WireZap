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

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.text.MessageFormat;
import java.time.Instant;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HexFormat;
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
 * An inventory of the responses the spiders received in the current session.
 *
 * <p>Browser spiders reload a page to reset its state before each action, browser extensions read a
 * page again after it loads, and the Traditional Spider asks for its starting page more than once.
 * When a spider sends a {@code GET} that matches one it sent moments earlier, with the same URL,
 * cookies, credentials and {@code Vary} request headers, this inventory can answer it with the
 * response the target sent instead of asking the target again.
 *
 * <p>A response is reused only when all of these hold:
 *
 * <ul>
 *   <li>The Traditional, AJAX or Client Spider sent the request, and receives only responses it
 *       received itself. A browser's document request is answered only with a response that was
 *       also received for a document request.
 *   <li>The target lets the response be stored and reused without asking it again: the response has
 *       no {@code no-store} or {@code no-cache} directive, no {@code Pragma: no-cache} and has not
 *       expired (RFC 9111, sections 4.2 and 5.2.2). {@link #UNCACHEABLE_KEY} also admits responses
 *       that forbid this.
 *   <li>If the target gave the response a lifetime, with {@code max-age}, {@code Expires} or,
 *       heuristically, {@code Last-Modified} (RFC 9111, section 4.2.2), it has not ended.
 *       Otherwise, the spider received the same response at least twice, the spider itself sent the
 *       request again, to reset or read the page, rather than a page sending it ({@code
 *       Sec-Fetch-Site} absent or {@code none}), and the response is not older than the time the
 *       target was seen to keep it unchanged. So a link a crawler clicks, or a request a page
 *       makes, always reaches the target, unless the target allowed its response to be reused. One
 *       exception, unless {@link #BROWSER_READS_KEY} is {@code false}: within {@value
 *       #READ_AFTER_DOCUMENT_MILLIS} milliseconds of a browser spider receiving a page for a
 *       document request, a read of the same page that the browser itself starts ({@code
 *       Sec-Fetch-Site: none} and {@code Sec-Fetch-Dest: empty}), as a browser extension does to
 *       analyse the page's source, gets the response the browser received.
 *   <li>A response that differs from the stored one marks that request as changing for the rest of
 *       the session and removes every entry for the host.
 *   <li>Nothing that can change the target's state happened since the request was sent: a request
 *       with an unsafe method from any component, a response that sets a cookie, a WebSocket
 *       upgrade or event stream for the host, or a change of session. A response that was in flight
 *       when one of these happened is not stored.
 *   <li>It was received at most {@link #MAX_AGE_KEY} seconds ago and has been reused fewer than
 *       {@value #SERVES_BEFORE_CONFIRMATION} times since the target last sent it.
 *   <li>The request the sender's listeners send has the URL, cookies and credentials the stored
 *       response was received for.
 * </ul>
 *
 * <p>The inventory keeps the response as the target sent it, before the sender's listeners changed
 * it, so that the sender can notify its listeners again for each reused exchange. Each reused
 * exchange carries an {@code Age} header and a note and is not marked as received from the target
 * host.
 *
 * @since 2.18.0
 */
public final class CrawlResponseReuse {

    /** The configuration key with the longest reuse in seconds; zero or less disables reuse. */
    public static final String MAX_AGE_KEY = "wirezap.crawl.reuse.maxAge";

    /**
     * The configuration key that, when {@code true}, also reuses responses the target marked as not
     * to be stored or reused without asking it again. They still need two identical responses.
     */
    public static final String UNCACHEABLE_KEY = "wirezap.crawl.reuse.uncacheable";

    /**
     * The configuration key that, when {@code false}, sends a browser's own read of a page it has
     * just loaded to the target, instead of answering it with the response to that load. On by
     * default, see {@link #DEFAULT_BROWSER_READS}.
     */
    public static final String BROWSER_READS_KEY = "wirezap.crawl.reuse.browserReads";

    /** Whether a browser's own read of a page it has just loaded is answered from that load. */
    public static final boolean DEFAULT_BROWSER_READS = true;

    /** The default longest reuse, in seconds. */
    public static final int DEFAULT_MAX_AGE_SECONDS = 60;

    /** How many times a response is reused before the target is asked for it again. */
    public static final int SERVES_BEFORE_CONFIRMATION = 3;

    /**
     * How long after a browser spider received a page for a document request its browser's own read
     * of the page, such as a browser extension reading the source, gets that response.
     */
    public static final long READ_AFTER_DOCUMENT_MILLIS = 1000;

    static final String STATS_SERVED = "stats.wirezap.crawl.reuse.served";
    static final String STATS_STORED = "stats.wirezap.crawl.reuse.stored";
    static final String STATS_CONFIRMED = "stats.wirezap.crawl.reuse.confirmed";
    static final String STATS_CHANGED = "stats.wirezap.crawl.reuse.changed";
    static final String STATS_INVALIDATED = "stats.wirezap.crawl.reuse.invalidated";
    static final String STATS_DISCARDED = "stats.wirezap.crawl.reuse.discarded";

    static final int MAX_ENTRIES = 2048;
    static final long MAX_TOTAL_BYTES = 64L * 1024 * 1024;
    static final int MAX_BODY_BYTES = 2 * 1024 * 1024;

    /** The most requests marked as changing, hosts marked as live and hosts with a generation. */
    static final int MAX_TRACKED = 4096;

    /**
     * Bytes counted for each entry besides its text and body: objects, arrays and references. About
     * 580 bytes were measured on a 64-bit JVM with compressed references.
     */
    static final int ENTRY_OVERHEAD = 768;

    /**
     * The most bytes of a body kept in one array. Garbage collectors give arrays from about 256 KiB
     * whole heap regions, which can double the memory a 2 MiB body takes; smaller pieces take what
     * they hold.
     */
    static final int CHUNK_BYTES = 64 * 1024;

    /** Bytes counted for each piece of a body: the array header and the reference to it. */
    static final int CHUNK_OVERHEAD = 24;

    /** The response field that names the caches that handled a response (RFC 9211). */
    static final String CACHE_STATUS = "Cache-Status";

    /** The name the inventory gives itself in {@value #CACHE_STATUS}. */
    static final String CACHE_NAME = "WireZap";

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
                    "Range");

    private static final Logger LOGGER = LogManager.getLogger(CrawlResponseReuse.class);

    private static final CrawlResponseReuse INSTANCE =
            new CrawlResponseReuse(
                    System::currentTimeMillis,
                    CrawlResponseReuse::configuredMaxAge,
                    CrawlResponseReuse::configuredUncacheable,
                    CrawlResponseReuse::configuredBrowserReads,
                    CrawlResponseReuse::currentSession);

    private final LongSupplier clock;
    private final IntSupplier maxAge;
    private final BooleanSupplier uncacheable;
    private final BooleanSupplier browserReads;
    private final Supplier<Object> session;

    /** The entries by request key, the least recently stored first. */
    private final LinkedHashMap<String, List<Entry>> entries = new LinkedHashMap<>();

    /** The digests of the requests whose response changed, the least recently marked first. */
    private final LinkedHashMap<String, Boolean> changingKeys = new LinkedHashMap<>();

    /** The hosts with a WebSocket connection or event stream, the least recently marked first. */
    private final LinkedHashMap<String, Boolean> liveHosts = new LinkedHashMap<>();

    /** How many times each host was invalidated, to discard responses that were in flight. */
    private final Map<String, Long> hostGenerations = new HashMap<>();

    /** Changes on every clear and on every cookie that applies to a domain. */
    private long generation;

    private Object entriesSession;
    private int entryCount;
    private long totalBytes;

    CrawlResponseReuse(
            LongSupplier clock,
            IntSupplier maxAge,
            BooleanSupplier uncacheable,
            BooleanSupplier browserReads,
            Supplier<Object> session) {
        this.clock = clock;
        this.maxAge = maxAge;
        this.uncacheable = uncacheable;
        this.browserReads = browserReads;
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
     * <p>A request with a method that can change the server state removes the entries for its host,
     * and a WebSocket upgrade stops reuse for its host. A crawl {@code GET} that can be answered
     * from, or added to, the inventory returns a request to pass to {@link #lookup(Request)} and
     * {@link #afterSend(Request, HttpMessage, Response)}.
     *
     * @param initiator the initiator of the sender.
     * @param message the message, might be {@code null}.
     * @param plainState whether the sender adds no cookies or credentials of its own (no user, no
     *     global HTTP state) and the request is not sent from within another; only asked for a
     *     crawl {@code GET}.
     * @return the crawl request, or {@code null} if the message is not eligible.
     */
    public Request beforeSend(int initiator, HttpMessage message, BooleanSupplier plainState) {
        return beforeSend(initiator, message, plainState, "");
    }

    /**
     * Like {@link #beforeSend(int, HttpMessage, BooleanSupplier)}, for a sender whose own cookies
     * are not in the request: its responses answer only the requests of the same {@code scope}.
     *
     * @param scope the sender's cookie jar ({@code ""} if it adds no cookies of its own).
     * @since 2.18.0
     */
    public Request beforeSend(
            int initiator, HttpMessage message, BooleanSupplier plainState, String scope) {
        if (message == null) {
            return null;
        }
        HttpRequestHeader header = message.getRequestHeader();
        String method = header.getMethod();
        String host = hostOf(header);
        if (method == null || !SAFE_METHODS.contains(method.toUpperCase(Locale.ROOT))) {
            invalidate(host, List.of());
            return null;
        }
        if (isWebSocketUpgrade(header)) {
            markLive(host);
            return null;
        }
        if (!CRAWL_INITIATORS.contains(initiator)
                || !HttpRequestHeader.GET.equals(method)
                || message.getRequestBody().length() != 0
                || CONDITIONAL_HEADERS.stream().anyMatch(name -> header.getHeader(name) != null)
                || directives(header.getHeaderValues(HttpHeader.CACHE_CONTROL))
                        .containsKey("no-store")) {
            return null;
        }
        if (host == null || maxAge.getAsInt() <= 0 || !plainState.getAsBoolean()) {
            return null;
        }
        // Copy the fields now: the sender's listeners can change the header while it is sent.
        Map<String, List<String>> fields = fields(header);
        String key =
                scope == null || scope.isEmpty()
                        ? String.join("\n", Integer.toString(initiator), method, wireKey(header))
                        : String.join(
                                "\n", Integer.toString(initiator), scope, method, wireKey(header));
        String digest = digest(key);
        boolean servable =
                initiator == HttpSender.SPIDER_INITIATOR && hasOnlyDefaultCacheFields(header)
                        || !asksForFreshResponse(header);
        boolean document =
                fields.getOrDefault("sec-fetch-dest", List.of()).stream()
                        .anyMatch(value -> "document".equalsIgnoreCase(value));
        // A browser sends none for what the user (here, the crawler) starts, such as a typed URL.
        boolean pageInitiated =
                fields.getOrDefault("sec-fetch-site", List.of()).stream()
                        .anyMatch(value -> !"none".equalsIgnoreCase(value));
        // The browser itself reads the page, without loading it, as an extension does.
        boolean browserRead =
                browserReads.getAsBoolean()
                        && hasOnly(fields, "sec-fetch-site", "none")
                        && hasOnly(fields, "sec-fetch-dest", "empty");
        synchronized (this) {
            checkSession();
            if (liveHosts.containsKey(host) || changingKeys.containsKey(digest)) {
                return null;
            }
            return new Request(
                    key,
                    digest,
                    header.getURI().toString(),
                    host,
                    fields,
                    servable,
                    document,
                    pageInitiated,
                    browserRead,
                    generation,
                    hostGenerations.getOrDefault(host, 0L));
        }
    }

    /**
     * Finds a stored response that can answer the given crawl request.
     *
     * <p>The response is chosen now, so the sender can notify its request listeners before it
     * applies the response. The copy checks again when it is applied, because the inventory may
     * have changed while the listeners were told.
     *
     * @param request the request returned by {@link #beforeSend}, might be {@code null}.
     * @return the response to apply, or {@code null} if the request must be sent.
     */
    public Copy lookup(Request request) {
        if (request == null || !request.servable) {
            return null;
        }
        long now = clock.getAsLong();
        synchronized (this) {
            checkSession();
            purgeExpired(now);
            Entry entry = servableEntry(request, now);
            if (entry == null) {
                return null;
            }
            return new Copy(this, entry);
        }
    }

    /**
     * Claims one serve of the given entry for a copy about to be applied.
     *
     * @return the time of the claim, or {@code -1} if the entry was removed, replaced or expired,
     *     or was served as often as it may be, since the copy was chosen.
     */
    private long claim(Entry entry) {
        long now = clock.getAsLong();
        synchronized (this) {
            // A change of session, an invalidation, a changed or newer response and expiry all
            // remove the entry, so a copy of it is applied only while it is still stored.
            checkSession();
            purgeExpired(now);
            List<Entry> variants = entries.get(entry.key);
            if (variants == null
                    || variants.stream().noneMatch(stored -> stored == entry)
                    || expired(entry, now)
                    || !entry.confirmed && !readable(entry, now)
                    || entry.serves >= SERVES_BEFORE_CONFIRMATION) {
                return -1;
            }
            entry.serves++;
            return now;
        }
    }

    /**
     * Updates the inventory with a response that is not answered from it, such as one to a redirect
     * the sender followed: a cookie removes the entries it applies to, and an event stream stops
     * reuse for its host.
     *
     * @param message the message with the response, might be {@code null}.
     */
    public void observe(HttpMessage message) {
        if (message != null) {
            observe(hostOf(message.getRequestHeader()), message.getResponseHeader());
        }
    }

    /**
     * Updates the inventory with a message that was sent to the target.
     *
     * <p>Besides what {@link #observe(HttpMessage)} does, a request with an unsafe method removes
     * the entries for its host again, as other spiders may have stored responses while it was in
     * flight. A response to a crawl request is stored, confirms the stored one, or, if it differs
     * from it, marks the request as changing.
     *
     * @param request the request returned by {@link #beforeSend}, might be {@code null}.
     * @param message the message sent, might be {@code null}.
     * @param received the response as the target sent it, before the listeners changed it, or
     *     {@code null} if it is not known: then the response is not stored.
     */
    public void afterSend(Request request, HttpMessage message, Response received) {
        if (message == null) {
            return;
        }
        HttpRequestHeader requestHeader = message.getRequestHeader();
        String host = hostOf(requestHeader);
        String method = requestHeader.getMethod();
        if (method == null || !SAFE_METHODS.contains(method.toUpperCase(Locale.ROOT))) {
            invalidate(host, List.of());
        }
        if (observe(host, message.getResponseHeader())
                || request == null
                || received == null
                || observe(host, received.parsed)) {
            return;
        }
        long now = clock.getAsLong();
        HttpResponseHeader responseHeader = received.parsed;
        Freshness freshness = Freshness.of(responseHeader, now);
        boolean storable =
                isComplete(request, message, received)
                        && (freshness.reusable || uncacheable.getAsBoolean());
        Map<String, List<String>> vary = varyValues(request.fields, responseHeader);
        String wire = wireKey(requestHeader);
        synchronized (this) {
            checkSession();
            if (generation != request.generation
                    || hostGenerations.getOrDefault(request.host, 0L) != request.hostGeneration) {
                // The target's state or the session may have changed while it was in flight. This
                // also covers a host marked live and a request marked changing in the meantime.
                Stats.incCounter(STATS_DISCARDED);
                return;
            }
            Entry existing = matchingEntry(request, now);
            if (existing != null && !existing.sameResponse(received)) {
                // A page that changes shows that the target's state changes, also for other pages.
                track(changingKeys, request.digest);
                invalidateLocked(request.host, List.of());
                Stats.incCounter(STATS_CHANGED);
                return;
            }
            if (!storable) {
                remove(request.key);
                return;
            }
            boolean confirmed = existing != null;
            add(
                    new Entry(
                            request,
                            vary,
                            wire,
                            received,
                            now,
                            confirmed ? Math.min(existing.stableSince, now) : now,
                            freshness,
                            confirmed || freshness.explicit,
                            request.document || confirmed && existing.document));
            Stats.incCounter(confirmed ? STATS_CONFIRMED : STATS_STORED);
        }
    }

    /** Removes every entry and every request and host marked as changing. */
    public synchronized void clear() {
        entries.clear();
        changingKeys.clear();
        liveHosts.clear();
        hostGenerations.clear();
        entryCount = 0;
        totalBytes = 0;
        generation++;
    }

    synchronized int size() {
        return entryCount;
    }

    synchronized long totalBytes() {
        return totalBytes;
    }

    /** Tells whether the counts match the entries and stay within the limits. */
    synchronized boolean isConsistent() {
        int count = 0;
        long bytes = 0;
        for (List<Entry> variants : entries.values()) {
            if (variants.isEmpty()) {
                return false;
            }
            for (Entry entry : variants) {
                count++;
                bytes += entry.size;
            }
        }
        return count == entryCount
                && bytes == totalBytes
                && count <= MAX_ENTRIES
                && bytes <= MAX_TOTAL_BYTES;
    }

    synchronized int trackedCount() {
        return changingKeys.size() + liveHosts.size() + hostGenerations.size();
    }

    /**
     * Applies a response that sets a cookie or opens an event stream.
     *
     * @return {@code true} if it did, {@code false} otherwise.
     */
    private boolean observe(String host, HttpResponseHeader header) {
        if (isEventStream(header)) {
            markLive(host);
            return true;
        }
        List<String> cookies = new ArrayList<>(header.getHeaderValues("Set-Cookie"));
        cookies.addAll(header.getHeaderValues("Set-Cookie2"));
        if (cookies.isEmpty()) {
            return false;
        }
        invalidate(host, cookieDomains(cookies));
        return true;
    }

    /**
     * Tells whether a client asks to revalidate, as a browser reload or a script's {@code no-cache}
     * fetch does. RFC 9111 lets such a request store the fresh response, so it is recorded but
     * always sent to the target.
     */
    private static boolean asksForFreshResponse(HttpRequestHeader header) {
        Map<String, String> directives =
                directives(header.getHeaderValues(HttpHeader.CACHE_CONTROL));
        return directives.containsKey("no-cache")
                || "0".equals(directives.get("max-age"))
                || hasPragmaNoCache(header);
    }

    /** Whether the request has the field, and every value of it is the given one. */
    private static boolean hasOnly(Map<String, List<String>> fields, String name, String value) {
        List<String> values = fields.getOrDefault(name, List.of());
        return !values.isEmpty() && values.stream().allMatch(value::equalsIgnoreCase);
    }

    private static boolean hasPragmaNoCache(HttpHeader header) {
        return header.getHeaderValues(HttpHeader.PRAGMA).stream()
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

    /** Parses Cache-Control values into lower-case directive names and unquoted arguments. */
    static Map<String, String> directives(List<String> values) {
        Map<String, String> directives = new HashMap<>();
        for (String value : values) {
            for (String directive : value.split(",")) {
                String[] pair = directive.split("=", 2);
                String name = pair[0].trim().toLowerCase(Locale.ROOT);
                if (name.isEmpty()) {
                    continue;
                }
                String argument = pair.length == 2 ? pair[1].trim() : "";
                if (argument.length() >= 2
                        && argument.startsWith("\"")
                        && argument.endsWith("\"")) {
                    argument = argument.substring(1, argument.length() - 1);
                }
                directives.putIfAbsent(name, argument);
            }
        }
        return directives;
    }

    private static boolean isWebSocketUpgrade(HttpRequestHeader header) {
        return header.getHeaderValues("Upgrade").stream()
                .anyMatch(value -> value.toLowerCase(Locale.ROOT).contains("websocket"));
    }

    private static boolean isEventStream(HttpResponseHeader header) {
        String contentType = header.getHeader(HttpHeader.CONTENT_TYPE);
        return contentType != null
                && contentType.toLowerCase(Locale.ROOT).startsWith("text/event-stream");
    }

    private static boolean isComplete(Request request, HttpMessage message, Response response) {
        HttpRequestHeader requestHeader = message.getRequestHeader();
        HttpResponseHeader header = response.parsed;
        if (!response.fromTarget
                || header.getStatusCode() != 200
                || !HttpRequestHeader.GET.equals(requestHeader.getMethod())
                || !request.uri.equals(requestHeader.getURI().toString())) {
            return false;
        }
        String vary = header.getHeader("Vary");
        if (vary != null && vary.contains("*")) {
            return false;
        }
        if (response.body == null) {
            return false;
        }
        int length = response.length;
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

    /** Gets what identifies the response a request receives: its URL, cookies and credentials. */
    private static String wireKey(HttpRequestHeader header) {
        return String.join(
                "\n",
                comparableUri(header.getURI()),
                String.join("\n", header.getHeaderValues(HttpHeader.COOKIE)),
                String.join("\n", header.getHeaderValues(HttpHeader.AUTHORIZATION)));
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

    /** Gets a fixed-size digest of a request key, so marking a request takes little memory. */
    private static String digest(String key) {
        try {
            return HexFormat.of()
                    .formatHex(
                            MessageDigest.getInstance("SHA-256")
                                    .digest(key.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private synchronized void markLive(String host) {
        if (host == null) {
            return;
        }
        checkSession();
        track(liveHosts, host);
        invalidateLocked(host, List.of());
    }

    private synchronized void invalidate(String host, List<String> domains) {
        checkSession();
        invalidateLocked(host, domains);
    }

    private void invalidateLocked(String host, List<String> domains) {
        if (host == null && domains.isEmpty()) {
            return;
        }
        if (host != null) {
            if (hostGenerations.size() >= MAX_TRACKED && !hostGenerations.containsKey(host)) {
                hostGenerations.clear();
                generation++;
            }
            hostGenerations.merge(host, 1L, Long::sum);
        }
        if (!domains.isEmpty()) {
            // A cookie for a domain applies to hosts no request in flight has named.
            generation++;
        }
        int removed = 0;
        Iterator<List<Entry>> keys = entries.values().iterator();
        while (keys.hasNext()) {
            List<Entry> variants = keys.next();
            if (appliesTo(variants.get(0).host, host, domains)) {
                for (Entry entry : variants) {
                    totalBytes -= entry.size;
                }
                entryCount -= variants.size();
                removed += variants.size();
                keys.remove();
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
        for (String domain : domains) {
            if (entryHost.equals(domain) || entryHost.endsWith("." + domain)) {
                return true;
            }
        }
        return false;
    }

    private static void track(LinkedHashMap<String, Boolean> tracked, String value) {
        tracked.remove(value);
        tracked.put(value, Boolean.TRUE);
        Iterator<String> oldest = tracked.keySet().iterator();
        while (tracked.size() > MAX_TRACKED) {
            oldest.next();
            oldest.remove();
        }
    }

    private void checkSession() {
        Object current = session.get();
        if (!Objects.equals(current, entriesSession)) {
            clear();
            entriesSession = current;
        }
    }

    /** Gets how much longer the entry may be reused, as the inventory decides now. */
    private long remainingMillis(Entry entry, long now) {
        long remaining =
                Math.min(maxAge.getAsInt() * 1000L, entry.lifetimeMillis)
                        - (now - entry.receivedAt);
        if (!entry.lifetimeGiven) {
            // A response read after its document load was received once, so this is zero.
            remaining =
                    Math.min(
                            remaining,
                            (entry.receivedAt - entry.stableSince) - (now - entry.receivedAt));
        }
        return Math.max(0, remaining);
    }

    /** Whether the browser's own read of a page may still get the response to its load. */
    private static boolean readable(Entry entry, long now) {
        return now - entry.receivedAt <= READ_AFTER_DOCUMENT_MILLIS;
    }

    private boolean expired(Entry entry, long now) {
        long limit = Math.min(maxAge.getAsInt() * 1000L, entry.lifetimeMillis);
        return now - entry.receivedAt >= limit || now < entry.receivedAt;
    }

    /** Gets the entry the request would be answered with, if it were servable. */
    private Entry matchingEntry(Request request, long now) {
        List<Entry> variants = entries.get(request.key);
        if (variants == null) {
            return null;
        }
        for (Entry entry : variants) {
            if (!expired(entry, now) && entry.matches(request.fields)) {
                return entry;
            }
        }
        return null;
    }

    private Entry servableEntry(Request request, long now) {
        Entry entry = matchingEntry(request, now);
        if (entry == null
                || entry.serves >= SERVES_BEFORE_CONFIRMATION
                || request.document && !entry.document) {
            return null;
        }
        if (!entry.confirmed) {
            // The browser reading the page it has just loaded gets what it rendered.
            return request.browserRead && entry.document && readable(entry, now) ? entry : null;
        }
        if (!entry.lifetimeGiven
                && (request.pageInitiated
                        || now - entry.receivedAt > entry.receivedAt - entry.stableSince)) {
            // Without a lifetime from the target, only the crawler's own repeats, and only for as
            // long as the target was seen to keep the response unchanged.
            return null;
        }
        return entry;
    }

    private void remove(String key) {
        List<Entry> variants = entries.remove(key);
        if (variants != null) {
            for (Entry entry : variants) {
                totalBytes -= entry.size;
            }
            entryCount -= variants.size();
        }
    }

    private void add(Entry entry) {
        // Move the key to the end, so the map stays in the order entries were last stored.
        List<Entry> variants = entries.remove(entry.key);
        if (variants == null) {
            variants = new ArrayList<>();
        }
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
        entries.put(entry.key, variants);
        entryCount++;
        totalBytes += entry.size;
        Iterator<List<Entry>> oldest = entries.values().iterator();
        while (entryCount > MAX_ENTRIES || totalBytes > MAX_TOTAL_BYTES) {
            for (Entry evicted : oldest.next()) {
                totalBytes -= evicted.size;
                entryCount--;
            }
            oldest.remove();
        }
    }

    /** Drops expired entries from the start of the map, which holds the least recently stored. */
    private void purgeExpired(long now) {
        Iterator<List<Entry>> oldest = entries.values().iterator();
        while (oldest.hasNext()) {
            List<Entry> variants = oldest.next();
            for (Entry entry : variants) {
                if (!expired(entry, now)) {
                    return;
                }
            }
            for (Entry entry : variants) {
                totalBytes -= entry.size;
            }
            entryCount -= variants.size();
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

    private static FileConfiguration configuration() {
        OptionsParam options = Model.getSingleton().getOptionsParam();
        return options == null ? null : options.getConfig();
    }

    private static int configuredMaxAge() {
        try {
            FileConfiguration config = configuration();
            return config == null
                    ? DEFAULT_MAX_AGE_SECONDS
                    : config.getInt(MAX_AGE_KEY, DEFAULT_MAX_AGE_SECONDS);
        } catch (RuntimeException e) {
            LOGGER.warn("Unreadable {}, using {} seconds.", MAX_AGE_KEY, DEFAULT_MAX_AGE_SECONDS);
            return DEFAULT_MAX_AGE_SECONDS;
        }
    }

    private static boolean configuredUncacheable() {
        try {
            FileConfiguration config = configuration();
            return config != null && config.getBoolean(UNCACHEABLE_KEY, false);
        } catch (RuntimeException e) {
            LOGGER.warn("Unreadable {}, reusing only responses that allow it.", UNCACHEABLE_KEY);
            return false;
        }
    }

    private static boolean configuredBrowserReads() {
        return browserReads(configuration());
    }

    /**
     * Tells whether the given configuration has the browser's reads answered.
     *
     * @param config the configuration, or {@code null} for the default.
     * @return {@code true} unless the configuration turns it off; {@code false} also if the value
     *     cannot be read, so that the reads go to the target.
     */
    static boolean browserReads(FileConfiguration config) {
        if (config == null) {
            return DEFAULT_BROWSER_READS;
        }
        try {
            return config.getBoolean(BROWSER_READS_KEY, DEFAULT_BROWSER_READS);
        } catch (RuntimeException e) {
            LOGGER.warn("Unreadable {}, sending the browser's reads.", BROWSER_READS_KEY);
            return false;
        }
    }

    private static Object currentSession() {
        Session current = Model.getSingleton().getSession();
        // Opening a session file loads it into the same object, with the file's ID.
        return new SessionKey(current, current.getSessionId());
    }

    private static long originAge(HttpResponseHeader header) {
        String age = header.getHeader("Age");
        if (age != null) {
            try {
                return Math.max(0, Long.parseLong(age.trim()));
            } catch (NumberFormatException e) {
                // Count the time in the inventory alone.
            }
        }
        return 0;
    }

    /** Equal while the same session object holds the same session. */
    private record SessionKey(Session session, long id) {}

    /**
     * Whether and how long the target lets a response be reused without asking it again (RFC 9111,
     * sections 4.2 and 5.2.2).
     *
     * @param reusable whether the response may be reused now.
     * @param explicit whether the target gave the response a lifetime.
     * @param lifetimeMillis how long the response stays fresh, from when it was received.
     */
    private record Freshness(boolean reusable, boolean explicit, long lifetimeMillis) {

        private static final Freshness NOT_REUSABLE = new Freshness(false, false, Long.MAX_VALUE);
        private static final Freshness NO_LIFETIME = new Freshness(true, false, Long.MAX_VALUE);

        static Freshness of(HttpResponseHeader header, long now) {
            Map<String, String> directives =
                    directives(header.getHeaderValues(HttpHeader.CACHE_CONTROL));
            if (directives.containsKey("no-store")
                    || directives.containsKey("no-cache")
                    || hasPragmaNoCache(header)) {
                return NOT_REUSABLE;
            }
            Long lifetime = explicitLifetime(header, directives, now);
            if (lifetime == null) {
                return NO_LIFETIME;
            }
            long remaining = lifetime - originAge(header);
            return remaining > 0 ? new Freshness(true, true, remaining * 1000) : NOT_REUSABLE;
        }

        /** Gets the lifetime in seconds, or {@code null} if the target did not give one. */
        private static Long explicitLifetime(
                HttpResponseHeader header, Map<String, String> directives, long now) {
            if (directives.containsKey("max-age")) {
                try {
                    return Math.max(0, Long.parseLong(directives.get("max-age")));
                } catch (NumberFormatException e) {
                    // RFC 9111, section 4.2.1: an invalid lifetime makes the response stale.
                    return 0L;
                }
            }
            String dateValue = header.getHeader("Date");
            Instant date = dateValue == null ? Instant.ofEpochMilli(now) : httpDate(dateValue);
            String expires = header.getHeader("Expires");
            if (expires != null) {
                Instant expiry = httpDate(expires);
                if (expiry == null || date == null) {
                    // RFC 9111, section 5.3: an invalid date, such as 0, is in the past.
                    return 0L;
                }
                return Math.max(0, expiry.getEpochSecond() - date.getEpochSecond());
            }
            String lastModified = header.getHeader("Last-Modified");
            Instant modified = lastModified == null ? null : httpDate(lastModified);
            if (modified == null || date == null) {
                return null;
            }
            // RFC 9111, section 4.2.2: a tenth of the time since it last changed, as browsers do.
            // A change at or after the response's date gives none.
            long heuristic = (date.getEpochSecond() - modified.getEpochSecond()) / 10;
            return heuristic > 0 ? heuristic : null;
        }

        private static Instant httpDate(String value) {
            try {
                return ZonedDateTime.parse(value.trim(), DateTimeFormatter.RFC_1123_DATE_TIME)
                        .toInstant();
            } catch (DateTimeParseException e) {
                return null;
            }
        }
    }

    /** A crawl {@code GET} that may be answered from, or added to, the inventory. */
    public static final class Request {
        private final String key;
        private final String digest;
        private final String uri;
        private final String host;
        private final Map<String, List<String>> fields;
        private final boolean servable;
        private final boolean document;
        private final boolean pageInitiated;
        private final boolean browserRead;
        private final long generation;
        private final long hostGeneration;

        private Request(
                String key,
                String digest,
                String uri,
                String host,
                Map<String, List<String>> fields,
                boolean servable,
                boolean document,
                boolean pageInitiated,
                boolean browserRead,
                long generation,
                long hostGeneration) {
            this.key = key;
            this.digest = digest;
            this.uri = uri;
            this.host = host;
            this.fields = fields;
            this.servable = servable;
            this.document = document;
            this.pageInitiated = pageInitiated;
            this.browserRead = browserRead;
            this.generation = generation;
            this.hostGeneration = hostGeneration;
        }
    }

    /** A response as the target sent it, before the sender's listeners changed it. */
    public static final class Response {
        private final String header;
        private final HttpResponseHeader parsed;

        /** The body in pieces, {@code null} if it is over the limit. */
        private final byte[][] body;

        private final int length;
        private final boolean fromTarget;

        private Response(HttpMessage message) throws HttpMalformedHeaderException {
            this.header = message.getResponseHeader().toString();
            // Parse a copy, so later changes to the message do not reach it.
            this.parsed = new HttpResponseHeader(header);
            this.length = message.getResponseBody().length();
            // A body over the limit is not stored, so it is not copied.
            this.body =
                    length > MAX_BODY_BYTES
                            ? null
                            : chunks(message.getResponseBody().getBytes(), length);
            this.fromTarget = message.isResponseFromTargetHost();
        }

        /**
         * Copies the response of the given message.
         *
         * @param message the message, must not be {@code null}.
         * @return the copy, or {@code null} if the response header cannot be read.
         */
        public static Response of(HttpMessage message) {
            try {
                return new Response(message);
            } catch (HttpMalformedHeaderException e) {
                return null;
            }
        }
    }

    private static byte[][] chunks(byte[] bytes, int length) {
        byte[][] chunks = new byte[(length + CHUNK_BYTES - 1) / CHUNK_BYTES][];
        for (int i = 0; i < chunks.length; i++) {
            int from = i * CHUNK_BYTES;
            chunks[i] = Arrays.copyOfRange(bytes, from, Math.min(length, from + CHUNK_BYTES));
        }
        return chunks;
    }

    private static byte[] join(byte[][] chunks, int length) {
        byte[] bytes = new byte[length];
        int at = 0;
        for (byte[] chunk : chunks) {
            System.arraycopy(chunk, 0, bytes, at, chunk.length);
            at += chunk.length;
        }
        return bytes;
    }

    /** A stored response chosen to answer a request. */
    public static final class Copy {
        private final CrawlResponseReuse inventory;
        private final Entry entry;

        private Copy(CrawlResponseReuse inventory, Entry entry) {
            this.inventory = inventory;
            this.entry = entry;
        }

        /**
         * Tells whether the given message, as the sender's listeners left its request, asks for the
         * URL with the cookies and credentials the stored response was received for.
         *
         * @param message the message to send.
         * @return {@code true} if it does, {@code false} otherwise.
         */
        public boolean answers(HttpMessage message) {
            return HttpRequestHeader.GET.equals(message.getRequestHeader().getMethod())
                    && entry.wire.equals(wireKey(message.getRequestHeader()));
        }

        /**
         * Sets the stored response on the given message, if the inventory still holds it.
         *
         * <p>The message is not changed if the response was removed, replaced or expired since the
         * copy was chosen, for example because a request the listeners sent changed the target's
         * state or the session changed, or if the response was reused as often as it may be.
         *
         * @param message the message to complete.
         * @return {@code true} if the message now has the response, {@code false} if it must be
         *     sent.
         */
        public boolean applyTo(HttpMessage message) {
            HttpResponseHeader responseHeader;
            try {
                responseHeader = new HttpResponseHeader(entry.header);
            } catch (HttpMalformedHeaderException e) {
                LOGGER.debug("Discarding an unreadable stored response: {}", e.getMessage());
                return false;
            }
            long now = inventory.claim(entry);
            if (now < 0) {
                return false;
            }
            long age = entry.originAge + Math.max(0, (now - entry.receivedAt) / 1000);
            // RFC 9111, section 5.1: a cache sends Age with a stored response.
            responseHeader.setHeader("Age", Long.toString(age));
            // RFC 9211: a cache adds itself to Cache-Status, after any cache that handled the
            // response before it. It also marks the exchange as a reused copy in exports.
            responseHeader.addHeader(
                    CACHE_STATUS,
                    CACHE_NAME + "; hit; ttl=" + inventory.remainingMillis(entry, now) / 1000);
            message.setResponseHeader(responseHeader);
            message.setResponseBody(join(entry.body, entry.length));
            message.setTimeSentMillis(now);
            message.setTimeElapsedMillis(0);
            message.setResponseFromTargetHost(false);
            message.setNote(note(entry.receivedAt, age));
            Stats.incCounter(STATS_SERVED);
            return true;
        }
    }

    private static final class Entry {
        private final String key;
        private final String host;
        private final Map<String, List<String>> vary;

        /** The URL, cookies and credentials of the request as sent. */
        private final String wire;

        private final String header;
        private final byte[][] body;
        private final int length;
        private final String contentType;
        private final long receivedAt;

        /** When the target first sent the response it has kept sending since. */
        private final long stableSince;

        private final long originAge;
        private final long lifetimeMillis;
        private final long size;

        /** Whether the target gave the response a lifetime. */
        private final boolean lifetimeGiven;

        /** Whether the target sent the response twice or gave it a lifetime. */
        private final boolean confirmed;

        /** Whether a document request received it; only such an entry answers one. */
        private final boolean document;

        /** How many times it was reused; guarded by the inventory. */
        private int serves;

        private Entry(
                Request request,
                Map<String, List<String>> vary,
                String wire,
                Response response,
                long receivedAt,
                long stableSince,
                Freshness freshness,
                boolean confirmed,
                boolean document) {
            this.key = request.key;
            this.host = request.host;
            this.vary = vary;
            this.wire = wire;
            this.header = response.header;
            this.body = response.body;
            this.length = response.length;
            this.contentType = response.parsed.getHeader(HttpHeader.CONTENT_TYPE);
            this.receivedAt = receivedAt;
            this.stableSince = stableSince;
            this.originAge = originAge(response.parsed);
            this.lifetimeMillis = freshness.lifetimeMillis;
            this.lifetimeGiven = freshness.explicit;
            this.confirmed = confirmed;
            this.document = document;
            long varyChars = 0;
            for (Map.Entry<String, List<String>> field : vary.entrySet()) {
                varyChars += field.getKey().length();
                for (String value : field.getValue()) {
                    varyChars += value.length();
                }
            }
            // Count text as UTF-16, the most a String takes.
            this.size =
                    2L * (key.length() + wire.length() + header.length() + varyChars)
                            + length
                            + (long) CHUNK_OVERHEAD * body.length
                            + ENTRY_OVERHEAD;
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

        private boolean sameResponse(Response response) {
            return response.parsed.getStatusCode() == 200
                    && response.body != null
                    && Objects.equals(
                            contentType, response.parsed.getHeader(HttpHeader.CONTENT_TYPE))
                    && Arrays.deepEquals(body, response.body);
        }
    }
}
