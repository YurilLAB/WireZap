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
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Collectors;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.testutils.TestUtils;

/** Runs whole crawls against a {@link FixtureSite} served by the test sender. */
abstract class CrawlTestBase extends TestUtils {

    static final String HOST = "http://site.test";

    /** A clock whose sleep only advances time. */
    static final class FakeClock implements CrawlClock {
        final AtomicLong now = new AtomicLong(1_000_000);
        final List<Long> sleeps = Collections.synchronizedList(new ArrayList<>());

        @Override
        public long millis() {
            return now.get();
        }

        @Override
        public void sleep(long millis) {
            sleeps.add(millis);
            now.addAndGet(Math.max(0, millis));
        }

        /** Advances time on every request, to test the duration budget. */
        void tick(long millis) {
            now.addAndGet(millis);
        }
    }

    /** A signed-in identity of the fixture site (cookie {@code sid}). */
    static class TestIdentity implements Identity {
        final String name;
        final FixtureSite site;
        volatile String token;
        final AtomicInteger reauths = new AtomicInteger();
        boolean indicators;
        boolean failReauth;

        TestIdentity(String name, FixtureSite site) {
            this.name = name;
            this.site = site;
            this.token = site.login(name);
        }

        @Override
        public String getName() {
            return name;
        }

        @Override
        public void prepare(HttpMessage msg) {
            msg.getRequestHeader().setHeader("Cookie", "sid=" + token);
        }

        @Override
        public Verdict verify(HttpMessage msg) {
            if (!indicators) {
                return Verdict.UNKNOWN;
            }
            String body = msg.getResponseBody().toString();
            if (body.contains("Signed in as " + name)) {
                return Verdict.SIGNED_IN;
            }
            return body.contains("type=\"password\"")
                            || msg.getResponseHeader().getStatusCode() == 302
                    ? Verdict.SIGNED_OUT
                    : Verdict.UNKNOWN;
        }

        @Override
        public boolean reauthenticate() {
            reauths.incrementAndGet();
            if (failReauth) {
                return true;
            }
            token = site.login(name);
            return true;
        }
    }

    /** Collects the stats counters. */
    static final class Counters {
        final Map<String, AtomicInteger> counts = new ConcurrentHashMap<>();

        void inc(String key) {
            counts.computeIfAbsent(key, k -> new AtomicInteger()).incrementAndGet();
        }

        int get(String key) {
            AtomicInteger c = counts.get(key);
            return c == null ? 0 : c.get();
        }
    }

    FakeClock clock;

    @org.junit.jupiter.api.BeforeEach
    void resetClock() {
        clock = null;
    }

    private static org.zaproxy.zap.utils.I18N savedMessages;

    /** ZAP always has its messages; some sender code (via the Model) needs them. */
    @org.junit.jupiter.api.BeforeAll
    static void setMessages() {
        savedMessages = org.parosproxy.paros.Constant.messages;
        org.parosproxy.paros.Constant.messages =
                new org.zaproxy.zap.utils.I18N(java.util.Locale.ENGLISH);
    }

    @org.junit.jupiter.api.AfterAll
    static void restoreMessages() {
        org.parosproxy.paros.Constant.messages = savedMessages;
    }

    private static Object savedModel;

    /**
     * The crawls send through a real {@code HttpSender}, which asks the model for the current
     * session. Without a model of the test's own that call builds ZAP's, in the developer's real
     * home directory, and takes its lock: a second test process (a mutation test run starts
     * several) then finds the home in use and exits.
     */
    @org.junit.jupiter.api.BeforeAll
    static void setModel() throws ReflectiveOperationException {
        savedModel = modelField().get(null);
        org.parosproxy.paros.model.Model model =
                org.mockito.Mockito.mock(org.parosproxy.paros.model.Model.class);
        org.parosproxy.paros.model.Session session =
                org.mockito.Mockito.mock(org.parosproxy.paros.model.Session.class);
        org.mockito.Mockito.when(model.getSession()).thenReturn(session);
        org.parosproxy.paros.model.Model.setSingletonForTesting(model);
    }

    @org.junit.jupiter.api.AfterAll
    static void restoreModel() throws ReflectiveOperationException {
        modelField().set(null, savedModel);
    }

    private static java.lang.reflect.Field modelField() throws NoSuchFieldException {
        // Read and restored as it was, without building one where there was none.
        java.lang.reflect.Field field =
                org.parosproxy.paros.model.Model.class.getDeclaredField("model");
        field.setAccessible(true);
        return field;
    }

    Counters counters;
    AtomicInteger historyIds;

    static CanonicalUrl url(String u) {
        try {
            return new Canonicalizer().canonicalize(u);
        } catch (Canonicalizer.RejectedUrlException e) {
            throw new IllegalArgumentException(u, e);
        }
    }

    /** A crawl that sends changes: the fixtures test what the classes send and refuse. */
    CrawlConfig.Builder config() {
        return CrawlConfig.builder()
                .probeWellKnown(false)
                .actionPolicy(ActionPolicy.CHANGES_ANYWHERE);
    }

    Crawler crawl(
            FixtureSite site, String start, CrawlConfig.Builder config, Identity... identities) {
        return crawl(site, start, config, ScopePolicy.origin(url(start)), 42L, identities);
    }

    Crawler crawl(
            FixtureSite site,
            String start,
            CrawlConfig.Builder config,
            ScopePolicy scope,
            long seed,
            Identity... identities) {
        Crawler crawler = newCrawler(site, start, config, scope, seed, identities);
        crawler.run();
        return crawler;
    }

    /** A crawler ready to run (not started). */
    Crawler newCrawler(
            FixtureSite site,
            String start,
            CrawlConfig.Builder config,
            ScopePolicy scope,
            long seed,
            Identity... identities) {
        setMessageHandler(site);
        if (clock == null) {
            clock = new FakeClock();
        }
        counters = new Counters();
        historyIds = new AtomicInteger();
        List<Identity> ids = new ArrayList<>(List.of(identities));
        if (ids.isEmpty()) {
            ids.add(Identity.guest());
        }
        Crawler crawler =
                new Crawler(
                        config.build(),
                        url(start),
                        scope,
                        new Canonicalizer(),
                        ids,
                        Transport.httpSender(),
                        msg -> historyIds.incrementAndGet(),
                        clock,
                        seed,
                        counters::inc);
        return crawler;
    }

    static List<Evidence.Node> nodes(Crawler c, String identity) {
        return c.getEvidence().getNodes().stream()
                .filter(n -> n.identity().equals(identity))
                .collect(Collectors.toList());
    }

    static List<Evidence.Node> verified(Crawler c, String identity) {
        return nodes(c, identity).stream()
                .filter(Evidence.Node::verified)
                .collect(Collectors.toList());
    }

    static List<String> verifiedUrls(Crawler c, String identity) {
        return verified(c, identity).stream().map(Evidence.Node::url).collect(Collectors.toList());
    }
}
