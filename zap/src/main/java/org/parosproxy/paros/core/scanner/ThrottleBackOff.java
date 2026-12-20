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
package org.parosproxy.paros.core.scanner;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BooleanSupplier;
import java.util.function.LongConsumer;
import java.util.function.LongSupplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.apache.commons.configuration.Configuration;
import org.apache.commons.httpclient.URI;
import org.apache.commons.httpclient.URIException;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpResponseHeader;
import org.zaproxy.zap.utils.Stats;

/**
 * Makes the active scan slow down when the site asks it to, and never send to the site before the
 * time the site gave.
 *
 * <p>The site throttles a request when it answers {@code 429 Too Many Requests}, or {@code 503
 * Service Unavailable} with {@code Retry-After}. The scan then holds back what the site throttled
 * until the time in {@code Retry-After}, or, without it, in a rate limit header ({@code RateLimit},
 * {@code RateLimit-Reset}, {@code X-RateLimit-Reset}). With no time at all it waits one second,
 * doubling while requests sent after the wait are throttled again, at most {@link #MAX_SECONDS_KEY}
 * seconds.
 *
 * <p>Many sites limit only some routes, such as sign-in or password reset, so a throttle first
 * holds back only requests to the same path, whatever their method. A thread waits up to a second
 * for such a route; a route held back for longer gives its requests no answer until its time comes,
 * so the threads go on to other routes. Once throttles come from {@value #SITE_ROUTES} different
 * routes within ten seconds the limit is taken to cover the whole site: every thread for the host
 * waits, and the host's requests are paced, evenly spaced, at half the rate the scan was sending
 * at, halving again at most once a second while the site throttles and growing by a twentieth each
 * second it does not (the additive increase and multiplicative decrease TCP uses). Only refusals
 * slow the pace, never slow responses, because time-based rules make the site answer slowly on
 * purpose. If the whole site asks for a longer wait than {@link #MAX_SECONDS_KEY} allows, the scan
 * of the host stops rather than send early.
 *
 * <p>A throttled request is sent again once, after the wait, only if its method is safe (GET, HEAD,
 * OPTIONS, TRACE): the site may have acted on a POST before refusing it (RFC 9110, section 9.2.2).
 * A request that gets no real answer, because it was refused again, not sent again or held back,
 * fails with an {@link UnansweredException}, so the rule never judges a refusal page, and is
 * counted against the rule in {@link #UNANSWERED_STATS}.
 *
 * <p>Each host starts paced at {@link #START_RATE_KEY} requests a second, doubling every half
 * second until the site throttles the scan or the pace passes {@value #MAX_PACED_RATE} a second
 * (slow start), so a scan does not open with a burst.
 *
 * <p>Waits happen before the request is sent, outside the time the HTTP sender measures for it, so
 * they do not change what time-based rules measure. Concurrent scans of the same host share the
 * pace and the holds. The network add-on's rate limit rules cap the request rate; this follows what
 * the site says.
 */
final class ThrottleBackOff {

    /** Whether the active scan backs off when the site throttles it. On by default. */
    static final String ENABLED_KEY = "wirezap.ascan.backoff.enabled";

    /**
     * The longest wait, in seconds, the scan accepts from the whole site; the scan of the host
     * stops if the site asks for longer.
     */
    static final String MAX_SECONDS_KEY = "wirezap.ascan.backoff.maxSeconds";

    /** The pace, in requests a second, each host starts at; 0 starts at full speed. */
    static final String START_RATE_KEY = "wirezap.ascan.backoff.startRate";

    static final int DEFAULT_MAX_SECONDS = 300;
    static final int DEFAULT_START_RATE = 50;

    /** How many times a throttled request is sent again. */
    static final int RETRIES = 1;

    /**
     * Throttles from this many routes within {@link #ROUTES_WINDOW_MILLIS} cover the whole site.
     */
    static final int SITE_ROUTES = 3;

    static final long ROUTES_WINDOW_MILLIS = 10_000;

    /** The longest a thread waits for a route held back. */
    static final long ROUTE_WAIT_MILLIS = 1000;

    static final String THROTTLED_STATS = "stats.ascan.backoff.throttled";
    static final String RETRIED_STATS = "stats.ascan.backoff.retried";
    static final String REFUSED_STATS = "stats.ascan.backoff.refused";
    static final String NOT_RESENT_STATS = "stats.ascan.backoff.notResent";
    static final String HELD_BACK_STATS = "stats.ascan.backoff.heldBack";
    static final String HOSTS_STOPPED_STATS = "stats.ascan.backoff.hostsStopped";
    static final String WAITED_STATS = "stats.ascan.backoff.waitMillis";

    /** Followed by the rule ID: the requests of the rule that got no real answer. */
    static final String UNANSWERED_STATS = "stats.ascan.backoff.unanswered.";

    /** The slowest pace, in requests a second, the scan slows to. */
    static final double MIN_RATE = 1;

    /** Above this pace, in requests a second, the scan stops pacing the host. */
    static final double MAX_PACED_RATE = 10_000;

    private static final Logger LOGGER = LogManager.getLogger(ThrottleBackOff.class);
    private static final Set<String> SAFE_METHODS =
            Set.of(
                    HttpRequestHeader.GET,
                    HttpRequestHeader.HEAD,
                    HttpRequestHeader.OPTIONS,
                    HttpRequestHeader.TRACE);
    private static final long FIRST_WAIT_MILLIS = 1000;
    private static final long STOP_CHECK_MILLIS = 200;
    private static final long LONG_WAIT_MILLIS = 10_000;
    // Any wait asked for beyond a day is as good as never; the cap keeps clock sums in range.
    private static final long MAX_ASKED_MILLIS = TimeUnit.DAYS.toMillis(1);
    private static final int MAX_ROUTE_LOGS = 10;
    private static final double DECREASE = 0.5;
    private static final double INCREASE = 1.05;
    private static final long ADJUST_MILLIS = 1000;
    private static final long RAMP_MILLIS = 500;
    private static final long MIN_SAMPLE_MILLIS = 10;
    private static final long MIN_WINDOW_MILLIS = 200;
    private static final Pattern DRAFT_RESET =
            Pattern.compile("(?<![\\w-])(?:t|reset)\\s*=\\s*\"?(\\d{1,12})");
    private static final String[] RESET_FIELDS = {
        "RateLimit-Reset", "X-RateLimit-Reset", "X-Rate-Limit-Reset"
    };

    private static final LongSupplier SYSTEM_CLOCK =
            () -> TimeUnit.NANOSECONDS.toMillis(System.nanoTime());

    /** The state of each site scanned, shared by the scans of the site. */
    static final Sites SITES = new Sites(SYSTEM_CLOCK);

    interface Sleeper {
        void sleep(long millis) throws InterruptedException;
    }

    /** A request the site gave no real answer to; the rule should skip what it was testing. */
    static final class UnansweredException extends IOException {
        private static final long serialVersionUID = 1L;

        UnansweredException(String message) {
            super(message);
        }
    }

    private final Site site;
    private final String host;

    /** The scanned host as {@code scheme://host:port}, to tell its requests from others. */
    private final String origin;

    private final long maxWaitMillis;
    private final long routeWaitMillis;
    private final LongSupplier clock;
    private final LongSupplier wallClock;
    private final Sleeper sleeper;
    private final LongConsumer onStop;
    private final AtomicLong throttled = new AtomicLong();
    private final AtomicLong retried = new AtomicLong();
    private final AtomicLong refused = new AtomicLong();
    private final AtomicLong notResent = new AtomicLong();
    private final AtomicLong heldBack = new AtomicLong();
    private final AtomicLong waited = new AtomicLong();
    private final AtomicBoolean reported = new AtomicBoolean();
    private final AtomicBoolean stopped = new AtomicBoolean();
    private final AtomicInteger routeLogs = new AtomicInteger();
    private final AtomicLong loggedUntil = new AtomicLong(Long.MIN_VALUE);

    /** A back-off with its own site state, for tests. */
    ThrottleBackOff(
            String host,
            int maxSeconds,
            double startRate,
            LongSupplier clock,
            LongSupplier wallClock,
            Sleeper sleeper,
            LongConsumer onStop) {
        this(host, maxSeconds, startRate, ROUTE_WAIT_MILLIS, clock, wallClock, sleeper, onStop);
    }

    /** A back-off with its own site state and the given longest wait for a route, for tests. */
    ThrottleBackOff(
            String host,
            int maxSeconds,
            double startRate,
            long routeWaitMillis,
            LongSupplier clock,
            LongSupplier wallClock,
            Sleeper sleeper,
            LongConsumer onStop) {
        this(
                new Site(clock, startRate),
                host,
                maxSeconds,
                routeWaitMillis,
                wallClock,
                sleeper,
                onStop);
    }

    ThrottleBackOff(
            Site site,
            String host,
            int maxSeconds,
            LongSupplier wallClock,
            Sleeper sleeper,
            LongConsumer onStop) {
        this(site, host, maxSeconds, ROUTE_WAIT_MILLIS, wallClock, sleeper, onStop);
    }

    private ThrottleBackOff(
            Site site,
            String host,
            int maxSeconds,
            long routeWaitMillis,
            LongSupplier wallClock,
            Sleeper sleeper,
            LongConsumer onStop) {
        this.site = site;
        this.host = host;
        this.origin = origin(host);
        this.maxWaitMillis = TimeUnit.SECONDS.toMillis(Math.max(0, maxSeconds));
        this.routeWaitMillis = Math.min(routeWaitMillis, maxWaitMillis);
        this.clock = site.clock;
        this.wallClock = wallClock;
        this.sleeper = sleeper;
        this.onStop = onStop;
    }

    /**
     * Gets the back-off the configuration asks for, sharing the state of the site with other scans
     * of it.
     *
     * @param host the host scanned, as {@code scheme://host:port}.
     * @param config the configuration, may be {@code null} for the defaults.
     * @param onStop called once, with the wait asked for, if the site asks for a longer wait than
     *     allowed, to stop the scan of the host.
     * @return the back-off, or {@code null} if it is turned off.
     */
    static ThrottleBackOff create(String host, Configuration config, LongConsumer onStop) {
        boolean enabled = true;
        int maxSeconds = DEFAULT_MAX_SECONDS;
        int startRate = DEFAULT_START_RATE;
        if (config != null) {
            try {
                enabled = config.getBoolean(ENABLED_KEY, true);
                maxSeconds = config.getInt(MAX_SECONDS_KEY, DEFAULT_MAX_SECONDS);
                startRate = config.getInt(START_RATE_KEY, DEFAULT_START_RATE);
            } catch (RuntimeException e) {
                LOGGER.warn("Using the default active scan back-off: {}", e.getMessage());
                enabled = true;
                maxSeconds = DEFAULT_MAX_SECONDS;
                startRate = DEFAULT_START_RATE;
            }
        }
        if (!enabled) {
            return null;
        }
        if (maxSeconds < 0) {
            maxSeconds = DEFAULT_MAX_SECONDS;
        }
        if (startRate < 0) {
            startRate = DEFAULT_START_RATE;
        }
        return new ThrottleBackOff(
                SITES.get(origin(host), startRate),
                host,
                maxSeconds,
                System::currentTimeMillis,
                Thread::sleep,
                onStop);
    }

    /**
     * Gets the origin of a host, {@code scheme://host:port} in lower case with the port given, so
     * that every scan of a site finds the same state.
     */
    static String origin(String host) {
        try {
            URI uri = new URI(host, false);
            String scheme = uri.getScheme();
            String name = uri.getHost();
            if (scheme != null && name != null) {
                scheme = scheme.toLowerCase(Locale.ROOT);
                int port = uri.getPort();
                if (port == -1) {
                    port = "https".equals(scheme) ? 443 : "http".equals(scheme) ? 80 : -1;
                }
                return scheme + "://" + name.toLowerCase(Locale.ROOT) + ":" + port;
            }
        } catch (URIException | RuntimeException e) {
            // Use the name as it is.
        }
        return host.toLowerCase(Locale.ROOT);
    }

    /**
     * Tells whether the request may be sent again after a refusal: its method does not change
     * anything on the server.
     */
    static boolean isSafe(HttpMessage message) {
        String method = message.getRequestHeader().getMethod();
        return method != null && SAFE_METHODS.contains(method.toUpperCase(Locale.ROOT));
    }

    /**
     * Waits until the site lets the request be sent: past the time the site gave for the whole host
     * and for the request's route, and to the request's turn at the current pace.
     *
     * @param message the request to send.
     * @param stop tells whether the scan, or the rule, stopped.
     * @param ruleId the ID of the rule sending the request.
     * @throws InterruptedIOException if the scan stops, or the thread is interrupted, while
     *     waiting.
     * @throws UnansweredException if the request's route is held back longer than a thread waits.
     */
    void await(HttpMessage message, BooleanSupplier stop, int ruleId) throws IOException {
        if (!isScannedHost(message)) {
            // Another host (an out-of-band server, a redirect elsewhere): not this site's turn.
            return;
        }
        Route route = site.route(message);
        boolean reserved = false;
        long slot = 0;
        while (true) {
            long now = clock.getAsLong();
            site.touch(now);
            long siteWait = site.notBefore.get() - now;
            if (siteWait > maxWaitMillis) {
                stopHost(siteWait);
            }
            if (stopped.get()) {
                throw new InterruptedIOException(
                        "The scan of " + host + " stopped: the site asked for a longer wait");
            }
            long routeWait = route == null ? 0 : route.notBefore.get() - now;
            if (routeWait > routeWaitMillis) {
                logHeldRoute(route, routeWait);
                throw unanswered(
                        ruleId,
                        heldBack,
                        HELD_BACK_STATS,
                        "The site holds back "
                                + route.key
                                + " for "
                                + seconds(routeWait)
                                + " s; the request was not sent");
            }
            if (siteWait <= 0 && routeWait <= 0 && !reserved) {
                slot = site.reserve();
                reserved = true;
                // The turn is on the clock as it reads now, which may have moved on: read it again.
                continue;
            }
            long wait = Math.max(siteWait, routeWait);
            if (reserved) {
                wait = Math.max(wait, slot - now);
            }
            if (wait <= 0) {
                return;
            }
            if (stop.getAsBoolean()) {
                throw new InterruptedIOException("Active scan stopped while waiting for " + host);
            }
            long nap = Math.min(wait, STOP_CHECK_MILLIS);
            try {
                sleeper.sleep(nap);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new InterruptedIOException("Interrupted while waiting for " + host);
            }
            waited.addAndGet(nap);
            Stats.incCounter(WAITED_STATS, nap);
        }
    }

    /**
     * Tells whether the site throttled the given response, and if so holds back what it throttled
     * until the time the site gave.
     *
     * @param message the message sent, with its response.
     * @return {@code true} if the site throttled it.
     */
    boolean throttled(HttpMessage message) {
        if (!isScannedHost(message)) {
            // Another host's 429 says nothing about the host scanned.
            return false;
        }
        HttpResponseHeader response = message.getResponseHeader();
        int status = response.getStatusCode();
        String retryAfter = response.getHeader("Retry-After");
        if (status != 429 && !(status == 503 && retryAfter != null)) {
            site.answered(message);
            return false;
        }
        long now = clock.getAsLong();
        long asked = retryAfterMillis(retryAfter, response);
        if (asked < 0) {
            asked = quotaResetMillis(response);
        }
        Hold hold = site.throttle(routeKey(message), now, asked, maxWaitMillis);
        throttled.incrementAndGet();
        Stats.incCounter(THROTTLED_STATS);
        if (reported.compareAndSet(false, true)) {
            LOGGER.info(
                    "{} answered {}{}, holding back {} for {} ms.",
                    host,
                    status,
                    retryAfter == null ? "" : " with Retry-After " + retryAfter,
                    hold.wholeSite() ? "the whole site" : routeKey(message),
                    hold.millis());
        }
        if (hold.wholeSite()) {
            if (asked > maxWaitMillis) {
                stopHost(asked);
            } else if (hold.millis() >= LONG_WAIT_MILLIS
                    && now + hold.millis() > loggedUntil.get() + ADJUST_MILLIS) {
                loggedUntil.set(now + hold.millis());
                LOGGER.info(
                        "{} asked the scan to wait {} s; it sends again at {}.",
                        host,
                        seconds(hold.millis()),
                        Instant.ofEpochMilli(wallClock.getAsLong() + hold.millis())
                                .atZone(ZoneId.systemDefault())
                                .toLocalTime()
                                .withNano(0));
            }
        }
        return true;
    }

    /** Notes that a throttled request is sent again. */
    void retrying() {
        retried.incrementAndGet();
        Stats.incCounter(RETRIED_STATS);
    }

    /**
     * Notes that a request was still throttled after it was sent again.
     *
     * @param ruleId the ID of the rule that sent it.
     * @return the exception to throw, so that the rule does not judge the refusal.
     */
    UnansweredException refused(int ruleId) {
        return unanswered(
                ruleId,
                refused,
                REFUSED_STATS,
                "The site refused the request again after the wait (HTTP 429 or 503)");
    }

    /**
     * Notes that a throttled request was not sent again because its method may change data.
     *
     * @param ruleId the ID of the rule that sent it.
     * @param message the request.
     * @return the exception to throw, so that the rule does not judge the refusal.
     */
    UnansweredException notResent(int ruleId, HttpMessage message) {
        return unanswered(
                ruleId,
                notResent,
                NOT_RESENT_STATS,
                "The site refused a "
                        + message.getRequestHeader().getMethod()
                        + " request, which is not sent again because the site may have acted on it");
    }

    private UnansweredException unanswered(
            int ruleId, AtomicLong counter, String stats, String reason) {
        counter.incrementAndGet();
        Stats.incCounter(stats);
        Stats.incCounter(UNANSWERED_STATS + ruleId);
        return new UnansweredException(reason);
    }

    private void stopHost(long asked) {
        if (stopped.compareAndSet(false, true)) {
            Stats.incCounter(HOSTS_STOPPED_STATS);
            LOGGER.warn(
                    "{} asked the scan to wait {} s, longer than {} ({} s), so the scan of the host"
                            + " stops and its assessment is incomplete.",
                    host,
                    seconds(asked),
                    MAX_SECONDS_KEY,
                    seconds(maxWaitMillis));
            if (onStop != null) {
                onStop.accept(asked);
            }
        }
    }

    private void logHeldRoute(Route route, long wait) {
        if (route.logged.compareAndSet(false, true)
                && routeLogs.incrementAndGet() <= MAX_ROUTE_LOGS) {
            LOGGER.info(
                    "{} holds back {} for {} s, as the site asked; the scan's requests to it get no"
                            + " answer until then.",
                    host,
                    route.key,
                    seconds(wait));
        }
    }

    private static long seconds(long millis) {
        return (millis + 999) / 1000;
    }

    /**
     * Gets the pace, in requests a second.
     *
     * @return the pace, infinite while the host is not paced.
     */
    double getRate() {
        return site.getRate();
    }

    boolean isWholeSite() {
        return site.wholeSite;
    }

    boolean isHostStopped() {
        return stopped.get();
    }

    long getRefusedCount() {
        return refused.get();
    }

    long getNotResentCount() {
        return notResent.get();
    }

    long getHeldBackCount() {
        return heldBack.get();
    }

    long getThrottledCount() {
        return throttled.get();
    }

    long getRetriedCount() {
        return retried.get();
    }

    long getWaitedMillis() {
        return waited.get();
    }

    /** Logs how often the site throttled the scan, if it did. */
    void logSummary() {
        if (throttled.get() > 0) {
            LOGGER.info(
                    "{} throttled the scan {} time(s); it waited {} ms and sent {} request(s) again."
                            + " {} request(s) got no answer: {} refused again, {} not sent again"
                            + " (method may change data), {} held back. The pace ended at {}.",
                    host,
                    throttled.get(),
                    waited.get(),
                    retried.get(),
                    refused.get() + notResent.get() + heldBack.get(),
                    refused.get(),
                    notResent.get(),
                    heldBack.get(),
                    Double.isInfinite(getRate())
                            ? "no limit"
                            : Math.round(getRate()) + " request(s) a second");
        }
    }

    /**
     * Gets the route of a request: its path. Rate limiters limit a path whatever the method, and a
     * scan rule may send the same path with another method.
     */
    static String routeKey(HttpMessage message) {
        String path = message.getRequestHeader().getURI().getEscapedPath();
        return path == null || path.isEmpty() ? "/" : path;
    }

    /** Whether the request is to the host scanned (same scheme, host and port). */
    private boolean isScannedHost(HttpMessage message) {
        if (!origin.contains("://")) {
            return true;
        }
        try {
            return origin.equals(origin(message.getRequestHeader().getURI().toString()));
        } catch (RuntimeException e) {
            return true;
        }
    }

    /**
     * The server's time when it answered, from the response's {@code Date} header, or the local
     * time if it has none that parses: an HTTP date in {@code Retry-After} is on the server's
     * clock.
     */
    private long serverNow(HttpResponseHeader response) {
        String date = response == null ? null : response.getHeader("Date");
        if (date != null && !date.isBlank()) {
            try {
                return ZonedDateTime.parse(date.trim(), DateTimeFormatter.RFC_1123_DATE_TIME)
                        .toInstant()
                        .toEpochMilli();
            } catch (DateTimeParseException e) {
                // The local clock, then.
            }
        }
        return wallClock.getAsLong();
    }

    private long retryAfterMillis(String value, HttpResponseHeader response) {
        if (value == null || value.isBlank()) {
            return -1;
        }
        String trimmed = value.trim();
        if (trimmed.chars().allMatch(Character::isDigit)) {
            try {
                return Math.min(
                        TimeUnit.SECONDS.toMillis(Long.parseLong(trimmed)), MAX_ASKED_MILLIS);
            } catch (NumberFormatException e) {
                return MAX_ASKED_MILLIS;
            }
        }
        try {
            long at =
                    ZonedDateTime.parse(trimmed, DateTimeFormatter.RFC_1123_DATE_TIME)
                            .toInstant()
                            .toEpochMilli();
            return Math.min(Math.max(0, at - serverNow(response)), MAX_ASKED_MILLIS);
        } catch (DateTimeParseException e) {
            return -1;
        }
    }

    /**
     * Gets when the quota is refilled, from the rate limit headers of a throttled response: the
     * IETF {@code RateLimit} field ({@code t} or {@code reset}, the latest if several), else {@code
     * RateLimit-Reset}, {@code X-RateLimit-Reset} or {@code X-Rate-Limit-Reset}, in seconds from
     * now or, for a large number, as a time in seconds or milliseconds since 1970.
     */
    private long quotaResetMillis(HttpResponseHeader response) {
        String field = response.getHeader("RateLimit");
        if (field != null) {
            long latest = -1;
            Matcher matcher = DRAFT_RESET.matcher(field);
            while (matcher.find()) {
                latest = Math.max(latest, Long.parseLong(matcher.group(1)));
            }
            if (latest >= 0) {
                return Math.min(TimeUnit.SECONDS.toMillis(latest), MAX_ASKED_MILLIS);
            }
        }
        for (String name : RESET_FIELDS) {
            String value = response.getHeader(name);
            if (value == null) {
                continue;
            }
            String trimmed = value.trim();
            if (trimmed.isEmpty()
                    || trimmed.length() > 15
                    || !trimmed.chars().allMatch(Character::isDigit)) {
                continue;
            }
            long number = Long.parseLong(trimmed);
            long millis;
            if (number > 100_000_000_000L) {
                millis = number - serverNow(response);
            } else if (number > 1_000_000_000L) {
                millis = number * 1000 - serverNow(response);
            } else {
                millis = TimeUnit.SECONDS.toMillis(number);
            }
            return Math.min(Math.max(0, millis), MAX_ASKED_MILLIS);
        }
        return -1;
    }

    private static long guess(int count) {
        return FIRST_WAIT_MILLIS << Math.min(Math.max(count, 1) - 1, 16);
    }

    /** How long a throttle holds back requests, and whether it holds back the whole site. */
    record Hold(boolean wholeSite, long millis) {}

    /** A route the site throttled, and until when. */
    static final class Route {
        private final String key;
        private final AtomicLong notBefore;
        private final AtomicInteger inARow = new AtomicInteger();
        private final AtomicBoolean logged = new AtomicBoolean();

        Route(String key, long now) {
            this.key = key;
            this.notBefore = new AtomicLong(now);
        }
    }

    private record Throttle(long at, String route) {}

    /** What the scans know about one site: when it may be sent to again, and the pace. */
    static final class Site {
        private static final long IDLE_MILLIS = TimeUnit.MINUTES.toMillis(5);
        private static final int MAX_ROUTES = 1024;

        private final LongSupplier clock;
        private final AtomicLong notBefore;
        private final AtomicInteger inARow = new AtomicInteger();
        private final Map<String, Route> routes = new ConcurrentHashMap<>();
        private volatile boolean wholeSite;
        private volatile long lastUsed;

        // Guarded by this. An infinite rate means the host is not paced.
        private final Deque<Throttle> recent = new ArrayDeque<>();
        private double rate;
        private boolean rampingUp;
        private double nextSlot;
        private long lastChange;
        private long lastDecrease;
        private long windowStart;
        private int windowSends;
        private double lastWindowRate;

        Site(LongSupplier clock, double startRate) {
            this.clock = clock;
            // Not before now: a far-off start would overflow when subtracted from the clock.
            long now = clock.getAsLong();
            this.notBefore = new AtomicLong(now);
            this.lastUsed = now;
            this.rate =
                    startRate > 0 && startRate <= MAX_PACED_RATE
                            ? startRate
                            : Double.POSITIVE_INFINITY;
            this.rampingUp = !Double.isInfinite(rate);
            this.nextSlot = now;
            this.lastChange = now;
            this.lastDecrease = now - ADJUST_MILLIS;
            this.windowStart = now;
        }

        Site touch(long now) {
            lastUsed = now;
            return this;
        }

        boolean idle(long now) {
            return now - lastUsed > IDLE_MILLIS && notBefore.get() <= now;
        }

        Route route(HttpMessage message) {
            return routes.isEmpty() ? null : routes.get(routeKey(message));
        }

        /** A response the site answered: the next wait starts again from one second. */
        void answered(HttpMessage message) {
            inARow.set(0);
            Route route = route(message);
            if (route != null) {
                route.inARow.set(0);
            }
        }

        synchronized Hold throttle(String key, long now, long asked, long maxWait) {
            recent.addLast(new Throttle(now, key));
            while (now - recent.peekFirst().at() > ROUTES_WINDOW_MILLIS) {
                recent.removeFirst();
            }
            if (!wholeSite) {
                Set<String> keys = new HashSet<>();
                for (Throttle throttle : recent) {
                    keys.add(throttle.route());
                }
                if (keys.size() >= SITE_ROUTES || routes.size() >= MAX_ROUTES) {
                    wholeSite = true;
                }
            }
            if (wholeSite) {
                // Only a request sent after the wait lengthens the next one: the other refusals
                // of the same overload were already on their way.
                int count =
                        now < notBefore.get()
                                ? Math.max(1, inARow.get())
                                : inARow.incrementAndGet();
                long wait = asked >= 0 ? asked : Math.min(guess(count), maxWait);
                notBefore.accumulateAndGet(now + wait, Math::max);
                slowDown(now);
                return new Hold(true, wait);
            }
            Route route = routes.computeIfAbsent(key, k -> new Route(k, now));
            int count =
                    now < route.notBefore.get()
                            ? Math.max(1, route.inARow.get())
                            : route.inARow.incrementAndGet();
            long wait = asked >= 0 ? asked : Math.min(guess(count), maxWait);
            route.notBefore.accumulateAndGet(now + wait, Math::max);
            return new Hold(false, wait);
        }

        /**
         * Takes the next turn to send.
         *
         * @return when the request may be sent, on the clock.
         */
        synchronized long reserve() {
            long now = clock.getAsLong();
            if (now - windowStart >= ADJUST_MILLIS) {
                lastWindowRate = windowSends * 1000.0 / (now - windowStart);
                windowStart = now;
                windowSends = 0;
            }
            windowSends++;
            if (Double.isInfinite(rate)) {
                return now;
            }
            if (now - lastChange >= (rampingUp ? RAMP_MILLIS : ADJUST_MILLIS)) {
                rate = rampingUp ? rate * 2 : Math.max(rate * INCREASE, rate + 1);
                lastChange = now;
                if (rate > MAX_PACED_RATE) {
                    rate = Double.POSITIVE_INFINITY;
                    rampingUp = false;
                    return now;
                }
            }
            double slot = Math.max(now, nextSlot);
            nextSlot = slot + 1000.0 / rate;
            return (long) Math.ceil(slot);
        }

        /** Halves the pace, at most once a second, from the rate the scan was sending at. */
        private void slowDown(long now) {
            if (now - lastDecrease < ADJUST_MILLIS && !Double.isInfinite(rate)) {
                // The other refusals of the same overload, already on their way.
                return;
            }
            // The rate the scan was sending at: over this second if it has run long enough to
            // tell, else the pace itself, or, before any pace, the busier of the last second and
            // this one.
            long elapsed = now - windowStart;
            double recentRate = windowSends * 1000.0 / Math.max(elapsed, MIN_SAMPLE_MILLIS);
            double sent;
            if (elapsed >= MIN_WINDOW_MILLIS) {
                sent = recentRate;
            } else if (Double.isInfinite(rate)) {
                sent = Math.max(lastWindowRate, recentRate);
            } else {
                sent = rate;
            }
            rate = Math.max(MIN_RATE, Math.min(rate, sent) * DECREASE);
            rampingUp = false;
            lastChange = now;
            lastDecrease = now;
            nextSlot = Math.max(nextSlot, now);
        }

        synchronized double getRate() {
            return rate;
        }
    }

    /** The state of each site, kept while scans use it and for five minutes after. */
    static final class Sites {
        private static final int PRUNE_SIZE = 64;

        private final LongSupplier clock;
        private final Map<String, Site> sites = new ConcurrentHashMap<>();

        Sites(LongSupplier clock) {
            this.clock = clock;
        }

        Site get(String origin, double startRate) {
            long now = clock.getAsLong();
            if (sites.size() >= PRUNE_SIZE) {
                sites.values().removeIf(site -> site.idle(now));
            }
            return sites.compute(
                    origin,
                    (key, site) ->
                            site == null || site.idle(now)
                                    ? new Site(clock, startRate)
                                    : site.touch(now));
        }

        int size() {
            return sites.size();
        }
    }
}
