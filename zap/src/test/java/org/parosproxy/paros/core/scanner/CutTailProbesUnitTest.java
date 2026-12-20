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
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.matchesPattern;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpResponseHeader;

/** Unit test for {@link CutTailProbes}. */
class CutTailProbesUnitTest {

    private static HttpMessage answer(String header, String body) throws Exception {
        HttpMessage message = new HttpMessage();
        message.setResponseHeader(new HttpResponseHeader("HTTP/1.1 200 OK\r\n" + header + "\r\n"));
        message.setResponseBody(body);
        return message;
    }

    /** An application that answers with what the given function makes of the value. */
    private static CutTailProbes.Sender application(UnaryOperator<String> page, List<String> sent) {
        return value -> {
            sent.add(value);
            try {
                return answer("", page.apply(value));
            } catch (Exception e) {
                throw new IOException(e);
            }
        };
    }

    private static String cut(String value) {
        return value.substring(0, value.length() - 1);
    }

    @Test
    void shouldAskForAProbeWhenTheAnswerShowsTheValueWithoutItsLastCharacter() throws Exception {
        assertThat(CutTailProbes.mayBeCut("SafeText", answer("", "<p>SafeTex</p>")), is(true));
        // Replaced, as some applications do.
        assertThat(CutTailProbes.mayBeCut("SafeText", answer("", "<p>SafeTexZ</p>")), is(true));
        // In a header.
        assertThat(
                CutTailProbes.mayBeCut("SafeText", answer("X-Seen: SafeTex\r\n", "none")),
                is(true));
    }

    @Test
    void shouldNotAskForAProbeWhenTheAnswerShowsTheWholeValueOrNoneOfIt() throws Exception {
        assertThat(CutTailProbes.mayBeCut("SafeText", answer("", "<p>SafeText</p>")), is(false));
        assertThat(
                CutTailProbes.mayBeCut("SafeText", answer("", "<p>SafeTex and SafeText</p>")),
                is(false));
        assertThat(
                CutTailProbes.mayBeCut("SafeText", answer("X-Seen: SafeText\r\n", "SafeTex")),
                is(false));
        assertThat(CutTailProbes.mayBeCut("SafeText", answer("", "<p>Welcome</p>")), is(false));
        assertThat(CutTailProbes.mayBeCut("SafeText", answer("", "")), is(false));
    }

    @Test
    void shouldNotJudgeAValueTooShortToMeanAnything() throws Exception {
        // "ba" is on any page; a three-character start is the least that is looked for.
        assertThat(CutTailProbes.mayBeCut("bar", answer("", "<p>ba</p>")), is(false));
        assertThat(CutTailProbes.mayBeCut("", answer("", "<p></p>")), is(false));
        assertThat(CutTailProbes.mayBeCut(null, answer("", "<p></p>")), is(false));
        assertThat(CutTailProbes.mayBeCut("bars", answer("", "<p>bar</p>")), is(true));
        assertThat(CutTailProbes.MIN_LENGTH, is(equalTo(4)));
        assertThat(CutTailProbes.mayBeCut("SafeText", null), is(false));
    }

    @Test
    void shouldProbeWithOneRandomTokenThatEndsInADigit() throws Exception {
        // Given
        List<String> sent = new ArrayList<>();
        // When
        boolean cut = CutTailProbes.probe(application(value -> "<p>" + cut(value) + "</p>", sent));
        // Then
        assertThat(cut, is(true));
        assertThat(sent, hasSize(1));
        assertThat(sent.get(0), matchesPattern("wz[a-z0-9]{7}7"));
        assertThat(CutTailProbes.token().equals(CutTailProbes.token()), is(false));
    }

    @Test
    void shouldFindATailTheApplicationReplaces() throws Exception {
        List<String> sent = new ArrayList<>();
        assertThat(
                CutTailProbes.probe(application(value -> "<p>" + cut(value) + "Z</p>", sent)),
                is(true));
        // Even when it replaces the tail with the letter the token could have ended in.
        assertThat(
                CutTailProbes.probe(application(value -> "<p>" + cut(value) + "z</p>", sent)),
                is(true));
    }

    @Test
    void shouldNotFindATailWhereTheValueComesBackWholeOrNotAtAll() throws Exception {
        List<String> sent = new ArrayList<>();
        assertThat(
                CutTailProbes.probe(application(value -> "<p>" + value + "</p>", sent)), is(false));
        assertThat(CutTailProbes.probe(application(value -> "<p>Welcome</p>", sent)), is(false));
        // Shown cut in one place and whole in another: a payload arrives whole there already.
        assertThat(
                CutTailProbes.probe(
                        application(value -> "<p>" + cut(value) + " " + value + "</p>", sent)),
                is(false));
        // Two characters short is another transformation, which one more character does not undo.
        assertThat(
                CutTailProbes.probe(application(value -> "<p>" + cut(cut(value)) + "!</p>", sent)),
                is(false));
    }

    @Test
    void shouldProbeAMessageAndParameterOnceForAllRules() {
        // Given
        CutTailProbes probes = new CutTailProbes();
        List<String> sent = new ArrayList<>();
        CutTailProbes.Sender cutting = application(value -> cut(value), sent);
        // When
        boolean first = probes.isCut("GET /a q", cutting);
        boolean again = probes.isCut("GET /a q", application(value -> value, sent));
        boolean other = probes.isCut("GET /a page", application(value -> value, sent));
        // Then
        assertThat(first, is(true));
        assertThat(again, is(true));
        assertThat(other, is(false));
        assertThat(sent, hasSize(2));
    }

    @Test
    void shouldAttackWhenTheProbeCannotBeSent() {
        // Given
        CutTailProbes probes = new CutTailProbes();
        // When
        boolean cut =
                probes.isCut(
                        "GET /a q",
                        value -> {
                            throw new IOException("connection reset");
                        });
        // Then: the recorded answer already showed a cut tail; the probe only saves requests.
        assertThat(cut, is(true));
    }
}
