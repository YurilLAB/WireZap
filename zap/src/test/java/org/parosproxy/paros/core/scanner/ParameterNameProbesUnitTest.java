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

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.endsWith;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.not;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMalformedHeaderException;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpResponseHeader;

/** Unit test for {@link ParameterNameProbes}. */
class ParameterNameProbesUnitTest {

    /** Answers each probe with the status and body the function gives for the name sent. */
    private static class App implements ParameterNameProbes.Sender {
        final List<String> names = Collections.synchronizedList(new ArrayList<>());
        private final Function<String, String> body;
        private final Function<String, Integer> status;

        App(Function<String, String> body) {
            this(body, name -> 200);
        }

        App(Function<String, String> body, Function<String, Integer> status) {
            this.body = body;
            this.status = status;
        }

        @Override
        public HttpMessage send(String name) throws IOException {
            names.add(name);
            HttpMessage answer = new HttpMessage();
            try {
                answer.setResponseHeader(
                        new HttpResponseHeader(
                                "HTTP/1.1 " + status.apply(name) + " OK\r\nX-A: b\r\n\r\n"));
            } catch (HttpMalformedHeaderException e) {
                throw new IOException(e);
            }
            answer.setResponseBody(body.apply(name));
            return answer;
        }
    }

    private static boolean probe(App app) throws IOException {
        return ParameterNameProbes.probe(app);
    }

    @Test
    void shouldAttackANameTheAnswerBringsBack() throws Exception {
        // Given
        App app = new App(name -> "<p>Unknown field " + name + "</p>");
        // When / Then
        assertThat(probe(app), is(true));
        assertThat(app.names.size(), is(equalTo(1)));
    }

    @Test
    void shouldAttackANameTheAnswerBringsBackInAHeader() throws Exception {
        // Given
        App app =
                new App(name -> "same", name -> 200) {
                    @Override
                    public HttpMessage send(String name) throws IOException {
                        HttpMessage answer = super.send(name);
                        answer.getResponseHeader().setHeader("Location", "/next?" + name + "=1");
                        return answer;
                    }
                };
        // When / Then
        assertThat(probe(app), is(true));
    }

    @Test
    void shouldAttackANameWhenTwoRandomNamesGetDifferentAnswers() throws Exception {
        // Given: a body that depends on the name without showing it.
        App sure =
                new App(
                        new Function<>() {
                            int calls;

                            @Override
                            public String apply(String name) {
                                return "answer " + calls++;
                            }
                        });
        // When / Then
        assertThat(probe(sure), is(true));
        assertThat(sure.names.size(), is(equalTo(2)));
    }

    @Test
    void shouldAttackANameWhenTwoRandomNamesGetDifferentStatuses() throws Exception {
        // Given
        App app =
                new App(
                        name -> "same",
                        new Function<>() {
                            int calls;

                            @Override
                            public Integer apply(String name) {
                                return calls++ == 0 ? 200 : 500;
                            }
                        });
        // When / Then
        assertThat(probe(app), is(true));
        assertThat(app.names.size(), is(equalTo(2)));
    }

    @Test
    void shouldAttackANameWhoseSyntaxBreakersChangeTheAnswer() throws Exception {
        // Given
        App app = new App(name -> name.contains("'") ? "SQL error" : "No results");
        // When / Then
        assertThat(probe(app), is(true));
        assertThat(app.names.size(), is(equalTo(3)));
        assertThat(app.names.get(2), endsWith(ParameterNameProbes.BREAKERS));
    }

    @Test
    void shouldAttackANameWhoseSyntaxBreakersChangeTheStatus() throws Exception {
        // Given
        App app = new App(name -> "same", name -> name.contains("|") ? 500 : 200);
        // When / Then
        assertThat(probe(app), is(true));
    }

    @Test
    void shouldSkipANameThatNeverChangesTheAnswer() throws Exception {
        // Given
        App app = new App(name -> "<p>Please give a name.</p>");
        // When / Then
        assertThat(probe(app), is(false));
        assertThat(app.names.size(), is(equalTo(3)));
    }

    @Test
    void shouldUseDifferentRandomTokens() throws Exception {
        // Given
        App app = new App(name -> "same");
        // When
        probe(app);
        // Then
        assertThat(app.names.get(0), matchesPattern("wz[a-z0-9]{8}"));
        assertThat(app.names.get(1), matchesPattern("wz[a-z0-9]{8}"));
        assertThat(app.names.get(1), is(not(equalTo(app.names.get(0)))));
        assertThat(
                app.names.get(2),
                matchesPattern(
                        "wz[a-z0-9]{8}"
                                + java.util.regex.Pattern.quote(ParameterNameProbes.BREAKERS)));
    }

    @Test
    void shouldAttackANameWhenAProbeCannotBeSent() {
        // Given
        ParameterNameProbes probes = new ParameterNameProbes();
        // When
        boolean attack =
                probes.isWorthAttacking(
                        "key",
                        name -> {
                            throw new IOException("reset");
                        });
        // Then
        assertThat(attack, is(true));
    }

    @Test
    void shouldProbeEachNameOnceForAllRules() {
        // Given
        ParameterNameProbes probes = new ParameterNameProbes();
        App app = new App(name -> "same");
        // When
        boolean first = probes.isWorthAttacking("GET /a\n\n33 0 q", app);
        boolean second = probes.isWorthAttacking("GET /a\n\n33 0 q", app);
        boolean other = probes.isWorthAttacking("GET /a\n\n33 1 page", app);
        // Then
        assertThat(first, is(false));
        assertThat(second, is(false));
        assertThat(other, is(false));
        assertThat(app.names.size(), is(equalTo(6)));
    }

    @Test
    void shouldKeepAFixedSizeDigestOfEachKey() {
        // Given
        String body = "note=" + "x".repeat(2_000_000);
        // When
        String large = ParameterNameProbes.digest("POST /a\n" + body + "\n33 0 note");
        String other = ParameterNameProbes.digest("POST /a\n" + body + "\n33 1 note");
        // Then
        assertThat(large.length(), is(equalTo(64)));
        assertThat(
                large, is(equalTo(ParameterNameProbes.digest("POST /a\n" + body + "\n33 0 note"))));
        assertThat(other.equals(large), is(false));
    }

    @Test
    void shouldProbeANameOnceWhenRulesAskTogether() throws Exception {
        // Given
        ParameterNameProbes probes = new ParameterNameProbes();
        CountDownLatch release = new CountDownLatch(1);
        App app =
                new App(name -> "same") {
                    @Override
                    public HttpMessage send(String name) throws IOException {
                        try {
                            release.await(5, TimeUnit.SECONDS);
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                        return super.send(name);
                    }
                };
        ExecutorService rules = Executors.newFixedThreadPool(4);
        try {
            List<Future<Boolean>> verdicts = new ArrayList<>();
            for (int i = 0; i < 4; i++) {
                verdicts.add(rules.submit(() -> probes.isWorthAttacking("key", app)));
            }
            // When
            release.countDown();
            // Then
            for (Future<Boolean> verdict : verdicts) {
                assertThat(verdict.get(10, TimeUnit.SECONDS), is(false));
            }
            assertThat(app.names.size(), is(equalTo(3)));
        } finally {
            rules.shutdownNow();
        }
    }
}
