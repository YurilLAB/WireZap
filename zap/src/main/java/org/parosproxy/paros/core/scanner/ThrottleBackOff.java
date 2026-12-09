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
package org.parosproxy.paros.core.scanner;

import java.io.InterruptedIOException;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BooleanSupplier;
import java.util.function.LongSupplier;
import org.apache.commons.configuration.Configuration;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpResponseHeader;
import org.zaproxy.zap.utils.Stats;

/**
 * Makes the active scan of one host slow down when the site asks it to.
 *
 * <p>A response {@code 429 Too Many Requests}, or {@code 503 Service Unavailable} with a {@code
 * Retry-After} header, makes every thread scanning the host wait until the time the site gave, at
 * most {@link #MAX_SECONDS_KEY} seconds, and the throttled request is sent once more, so the scan
 * rule sees the site's real answer rather than the refusal. Without a {@code Retry-After} the wait
 * starts at one second and doubles each time a request sent after the wait is refused again; a
 * response that is not throttled starts it again from one second. A 503 without {@code Retry-After}
 * is more often an error than a request to slow down, so it is left to the scan rule.
 *
 * <p>A wait alone is not enough: once it ends every thread sends at once and the site refuses
 * again. So from the first throttle the scan also paces the host's requests, spaced evenly: the
 * pace starts at half the rate the scan was sending at, halves again each time the site throttles,
 * at most once a second, and grows by a twentieth each second the site does not, the additive
 * increase and multiplicative decrease that TCP uses. Only refusals slow the pace, never slow
 * responses, because time-based scan rules make the site answer slowly on purpose.
 *
 * <p>The network add-on's rate limit rules cap the request rate; this follows what the site says.
 */
final class ThrottleBackOff {

    /** Whether the active scan backs off when the site throttles it. On by default. */
    static final String ENABLED_KEY = "wirezap.ascan.backoff.enabled";

    /** The longest wait, in seconds, for one throttled response. */
    static final String MAX_SECONDS_KEY = "wirezap.ascan.backoff.maxSeconds";

    static final int DEFAULT_MAX_SECONDS = 30;

    /** How many times a throttled request is sent again. */
    static final int RETRIES = 1;

    static final String THROTTLED_STATS = "stats.ascan.backoff.throttled";
    static final String RETRIED_STATS = "stats.ascan.backoff.retried";
    static final String REFUSED_STATS = "stats.ascan.backoff.refused";
    static final String WAITED_STATS = "stats.ascan.backoff.waitMillis";

    private static final Logger LOGGER = LogManager.getLogger(ThrottleBackOff.class);
    private static final long FIRST_WAIT_MILLIS = 1000;
    private static final long STOP_CHECK_MILLIS = 200;

    /** The slowest pace, in requests a second. */
    static final double MIN_RATE = 1;

    /** Above this pace, in requests a second, the scan stops pacing the host. */
    static final double MAX_PACED_RATE = 10_000;

    private static final double DECREASE = 0.5;
    private static final double INCREASE = 1.05;
    private static final long ADJUST_MILLIS = 1000;
    private static final long MIN_SAMPLE_MILLIS = 10;
    private static final long MIN_WINDOW_MILLIS = 200;

    interface Sleeper {
        void sleep(long millis) throws InterruptedException;
    }

    private final String host;
    private final long maxWaitMillis;
    private final LongSupplier clock;
    private final LongSupplier wallClock;
    private final Sleeper sleeper;
    private final AtomicLong notBefore;
    private final AtomicInteger inARow = new AtomicInteger();
    private final AtomicLong throttled = new AtomicLong();
    private final AtomicLong retried = new AtomicLong();
    private final AtomicLong refused = new AtomicLong();
    private final AtomicLong waited = new AtomicLong();
    private final AtomicBoolean reported = new AtomicBoolean();

    // The pace, guarded by this. An infinite rate means the host is not paced.
    private double rate = Double.POSITIVE_INFINITY;
    private double nextSlot;
    private long lastChange;
    private long lastDecrease;
    private long windowStart;
    private int windowSends;
    private double lastWindowRate;

    ThrottleBackOff(String host, int maxSeconds) {
        this(
                host,
                maxSeconds,
                () -> TimeUnit.NANOSECONDS.toMillis(System.nanoTime()),
                System::currentTimeMillis,
                Thread::sleep);
    }

    ThrottleBackOff(
            String host,
            int maxSeconds,
            LongSupplier clock,
            LongSupplier wallClock,
            Sleeper sleeper) {
        this.host = host;
        this.maxWaitMillis = TimeUnit.SECONDS.toMillis(Math.max(0, maxSeconds));
        this.clock = clock;
        this.wallClock = wallClock;
        this.sleeper = sleeper;
        // Not before now: a far-off start would overflow when subtracted from the clock.
        long now = clock.getAsLong();
        this.notBefore = new AtomicLong(now);
        this.nextSlot = now;
        this.lastChange = now - ADJUST_MILLIS;
        this.lastDecrease = now - ADJUST_MILLIS;
        this.windowStart = now;
    }

    /**
     * Gets the back-off the configuration asks for.
     *
     * @param host the host scanned, for the log.
     * @param config the configuration, may be {@code null} for the defaults.
     * @return the back-off, or {@code null} if it is turned off.
     */
    static ThrottleBackOff create(String host, Configuration config) {
        boolean enabled = true;
        int maxSeconds = DEFAULT_MAX_SECONDS;
        if (config != null) {
            try {
                enabled = config.getBoolean(ENABLED_KEY, true);
                maxSeconds = config.getInt(MAX_SECONDS_KEY, DEFAULT_MAX_SECONDS);
            } catch (RuntimeException e) {
                LOGGER.warn("Using the default active scan back-off: {}", e.getMessage());
                enabled = true;
                maxSeconds = DEFAULT_MAX_SECONDS;
            }
        }
        if (!enabled) {
            return null;
        }
        if (maxSeconds < 0) {
            maxSeconds = DEFAULT_MAX_SECONDS;
        }
        return new ThrottleBackOff(host, maxSeconds);
    }

    /**
     * Waits until the time the site asked for has passed and, once the site has throttled the scan,
     * until this request's turn at the current pace.
     *
     * @param stopped tells whether the scan stopped.
     * @throws InterruptedIOException if the scan stops, or the thread is interrupted, while
     *     waiting.
     */
    void await(BooleanSupplier stopped) throws InterruptedIOException {
        waitUntil(notBefore::get, stopped);
        long slot = reserve();
        // A throttle while this request waits for its turn moves the turn past the site's wait.
        waitUntil(() -> Math.max(slot, notBefore.get()), stopped);
    }

    private void waitUntil(LongSupplier target, BooleanSupplier stopped)
            throws InterruptedIOException {
        while (true) {
            long remaining = target.getAsLong() - clock.getAsLong();
            if (remaining <= 0) {
                return;
            }
            if (stopped.getAsBoolean()) {
                throw new InterruptedIOException("Active scan stopped while waiting for " + host);
            }
            long nap = Math.min(remaining, STOP_CHECK_MILLIS);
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
     * Tells whether the site throttled the given response, and if so when to send again.
     *
     * @param message the message sent, with its response.
     * @return {@code true} if the site throttled it.
     */
    boolean throttled(HttpMessage message) {
        HttpResponseHeader response = message.getResponseHeader();
        int status = response.getStatusCode();
        String retryAfter = response.getHeader("Retry-After");
        if (status != 429 && !(status == 503 && retryAfter != null)) {
            inARow.set(0);
            return false;
        }
        long now = clock.getAsLong();
        // Only a request sent after the wait lengthens the next one: the other refusals of the
        // same overload were already on their way.
        int count = now < notBefore.get() ? Math.max(1, inARow.get()) : inARow.incrementAndGet();
        long wait = retryAfterMillis(retryAfter);
        if (wait < 0) {
            wait = FIRST_WAIT_MILLIS << Math.min(count - 1, 16);
        }
        wait = Math.min(wait, maxWaitMillis);
        notBefore.accumulateAndGet(now + wait, Math::max);
        slowDown(now);
        throttled.incrementAndGet();
        Stats.incCounter(THROTTLED_STATS);
        if (reported.compareAndSet(false, true)) {
            LOGGER.info(
                    "{} answered {}{}, waiting {} ms before the scan sends again.",
                    host,
                    status,
                    retryAfter == null ? "" : " with Retry-After " + retryAfter,
                    wait);
        }
        return true;
    }

    /**
     * Takes the next turn to send.
     *
     * @return when the request may be sent, on the clock.
     */
    private synchronized long reserve() {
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
        if (now - lastChange >= ADJUST_MILLIS) {
            rate = Math.max(rate * INCREASE, rate + 1);
            lastChange = now;
            if (rate > MAX_PACED_RATE) {
                rate = Double.POSITIVE_INFINITY;
                return now;
            }
        }
        double slot = Math.max(now, nextSlot);
        nextSlot = slot + 1000.0 / rate;
        return (long) Math.ceil(slot);
    }

    /** Halves the pace, at most once a second, from the rate the scan was sending at. */
    private synchronized void slowDown(long now) {
        if (now - lastDecrease < ADJUST_MILLIS && !Double.isInfinite(rate)) {
            // The other refusals of the same overload, already on their way.
            return;
        }
        // The rate the scan was sending at: over this second if it has run long enough to tell,
        // else the pace itself, or, before any pace, the busier of the last second and this one.
        long elapsed = now - windowStart;
        double recent = windowSends * 1000.0 / Math.max(elapsed, MIN_SAMPLE_MILLIS);
        double sent;
        if (elapsed >= MIN_WINDOW_MILLIS) {
            sent = recent;
        } else if (Double.isInfinite(rate)) {
            sent = Math.max(lastWindowRate, recent);
        } else {
            sent = rate;
        }
        double from = Math.min(rate, sent);
        rate = Math.max(MIN_RATE, from * DECREASE);
        lastChange = now;
        lastDecrease = now;
        nextSlot = Math.max(nextSlot, now);
    }

    /**
     * Gets the pace, in requests a second.
     *
     * @return the pace, infinite while the host is not paced.
     */
    synchronized double getRate() {
        return rate;
    }

    /** Notes that a throttled request is sent again. */
    void retrying() {
        retried.incrementAndGet();
        Stats.incCounter(RETRIED_STATS);
    }

    /**
     * Notes that a request was still throttled after it was sent again, so the rule got the
     * refusal.
     */
    void refused() {
        refused.incrementAndGet();
        Stats.incCounter(REFUSED_STATS);
    }

    long getRefusedCount() {
        return refused.get();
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
                    "{} throttled the scan {} time(s); it waited {} ms, sent {} request(s) again,"
                            + " {} were still refused, and the pace ended at {} request(s) a"
                            + " second.",
                    host,
                    throttled.get(),
                    waited.get(),
                    retried.get(),
                    refused.get(),
                    Double.isInfinite(getRate()) ? "no limit" : Math.round(getRate()));
        }
    }

    private long retryAfterMillis(String value) {
        if (value == null || value.isBlank()) {
            return -1;
        }
        String trimmed = value.trim();
        if (trimmed.chars().allMatch(Character::isDigit)) {
            try {
                return TimeUnit.SECONDS.toMillis(Long.parseLong(trimmed));
            } catch (NumberFormatException e) {
                // Longer than any wait allowed.
                return Long.MAX_VALUE;
            }
        }
        try {
            long at =
                    ZonedDateTime.parse(trimmed, DateTimeFormatter.RFC_1123_DATE_TIME)
                            .toInstant()
                            .toEpochMilli();
            return Math.max(0, at - wallClock.getAsLong());
        } catch (DateTimeParseException e) {
            return -1;
        }
    }
}
