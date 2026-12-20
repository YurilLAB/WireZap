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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import com.code_intelligence.jazzer.junit.FuzzTest;
import java.io.InterruptedIOException;
import java.util.ArrayList;
import java.util.List;
import org.apache.commons.httpclient.URI;
import org.parosproxy.paros.network.HttpMalformedHeaderException;
import org.parosproxy.paros.network.HttpMessage;

/**
 * The active scan's back-off reads the waits a site asks for from its headers. Whatever the headers
 * say, the scan never waits longer than it allows and never sends before the time the site gave: it
 * either waits, holds the route back or stops the scan of the host.
 */
class ThrottleBackOffFuzzTest {

    private static final int MAX_SECONDS = 300;
    private static final long MAX_MILLIS = MAX_SECONDS * 1000L;
    private static final long WALL = 1_800_000_000_000L;

    private static final List<String> FIELDS =
            List.of(
                    "Retry-After",
                    "RateLimit",
                    "RateLimit-Reset",
                    "X-RateLimit-Reset",
                    "X-Rate-Limit-Reset",
                    "Date");

    private long now;
    private int naps;

    private void sleep(long millis) {
        if (millis <= 0) {
            throw new AssertionError("a nap of " + millis + " ms");
        }
        if (++naps > 100_000) {
            throw new AssertionError("still waiting after 100,000 naps");
        }
        now += millis;
    }

    private static HttpMessage request(String path) throws Exception {
        return new HttpMessage(new URI("http://example.com" + path, true));
    }

    @FuzzTest(maxDuration = "30s")
    void waitsFollowTheSite(FuzzedDataProvider data) throws Exception {
        now = data.consumeLong(0, 1L << 40);
        naps = 0;
        List<Long> stops = new ArrayList<>();
        ThrottleBackOff backOff =
                new ThrottleBackOff(
                        "http://example.com:80",
                        MAX_SECONDS,
                        0,
                        MAX_MILLIS,
                        () -> now,
                        () -> WALL,
                        this::sleep,
                        stops::add);
        int status = data.pickValue(List.of(429, 503, 200, 500));
        StringBuilder head = new StringBuilder("HTTP/1.1 " + status + " Status\r\n");
        String retryAfter = null;
        for (int i = data.consumeInt(0, 3); i > 0; i--) {
            String field = data.pickValue(FIELDS);
            String value = data.consumeString(40).replace('\r', ' ').replace('\n', ' ');
            if ("Retry-After".equals(field)) {
                if (retryAfter != null) {
                    continue;
                }
                retryAfter = value;
            }
            head.append(field).append(": ").append(value).append("\r\n");
        }
        HttpMessage answer = request("/r");
        try {
            answer.setResponseHeader(head.append("\r\n").toString());
        } catch (HttpMalformedHeaderException e) {
            return;
        }
        boolean throttled = backOff.throttled(answer);
        if (status == 429) {
            assertTrue(throttled, "a 429 was not taken for a throttle");
        }
        if (status == 200 || status == 500) {
            assertEquals(false, throttled, status + " taken for a throttle");
        }

        long before = now;
        boolean sent;
        try {
            backOff.await(request("/r"), () -> false, 1);
            sent = true;
        } catch (ThrottleBackOff.UnansweredException e) {
            sent = false;
        } catch (InterruptedIOException e) {
            assertEquals(1, stops.size(), "the scan stopped without telling: " + e.getMessage());
            sent = false;
        }
        long waited = now - before;
        assertTrue(waited <= MAX_MILLIS, "waited " + waited + " ms, more than allowed");
        assertTrue(stops.size() <= 1, "the scan of the host was stopped twice");

        String digits = retryAfter == null ? "" : retryAfter.trim();
        if (sent
                && throttled
                && !digits.isEmpty()
                && digits.length() < 10
                && digits.chars().allMatch(c -> c >= '0' && c <= '9')) {
            long asked = Long.parseLong(digits) * 1000;
            assertTrue(
                    waited >= Math.min(asked, MAX_MILLIS),
                    "sent after " + waited + " ms, the site asked for " + asked + " ms");
        }

        // Another route is not held back by a route's throttle, unless it covers the whole site.
        if (!backOff.isWholeSite() && !backOff.isHostStopped()) {
            long start = now;
            backOff.await(request("/other"), () -> false, 1);
            assertEquals(start, now, "another route waited");
        }
    }
}
