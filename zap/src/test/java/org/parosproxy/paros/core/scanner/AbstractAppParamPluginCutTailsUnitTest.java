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
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.matchesPattern;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.apache.commons.httpclient.URI;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.model.Session;
import org.parosproxy.paros.network.HtmlParameter;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpResponseHeader;
import org.parosproxy.paros.network.HttpSender;
import org.zaproxy.zap.WithConfigsTest;
import org.zaproxy.zap.extension.ascan.VariantFactory;
import org.zaproxy.zap.model.StandardParameterParser;
import org.zaproxy.zap.utils.I18N;

/**
 * Unit test for the values of {@link AbstractAppParamPlugin} whose last character the application
 * drops ({@link VariantCutTails}).
 */
class AbstractAppParamPluginCutTailsUnitTest extends WithConfigsTest {

    private static final String ATTACK = "<script>alert(1)</script>";

    private HostProcess parent;
    private final List<String> requests = new ArrayList<>();

    /**
     * The application writes "name" without its last character (as the OWASP Benchmark's cases that
     * the reflected XSS rule missed), "q" whole, the Referer header with its last character
     * replaced, and nothing of "lang".
     */
    private static String page(HttpMessage message) throws Exception {
        StringBuilder body = new StringBuilder("<p>");
        String query = message.getRequestHeader().getURI().getEscapedQuery();
        for (String pair : query.split("&")) {
            String[] nameValue = pair.split("=", 2);
            String value = URLDecoder.decode(nameValue[1], StandardCharsets.UTF_8);
            if (nameValue[0].equals("name") && !value.isEmpty()) {
                body.append("Hello ").append(value, 0, value.length() - 1).append(". ");
            } else if (nameValue[0].equals("q")) {
                body.append("Results for ").append(value).append(". ");
            }
        }
        String referer = message.getRequestHeader().getHeader(HttpRequestHeader.REFERER);
        if (referer != null && !referer.isEmpty()) {
            body.append("From ").append(referer, 0, referer.length() - 1).append("Z.");
        }
        return body.append("</p>").toString();
    }

    @BeforeEach
    void setUp() throws Exception {
        Session session = mock(Session.class);
        StandardParameterParser parser = new StandardParameterParser();
        lenient().when(session.getUrlParamParser(anyString())).thenReturn(parser);
        lenient().when(session.getFormParamParser(anyString())).thenReturn(parser);
        lenient()
                .when(session.getParameters(any(HttpMessage.class), any(HtmlParameter.Type.class)))
                .thenCallRealMethod();
        lenient().when(model.getSession()).thenReturn(session);

        HttpSender sender = mock(HttpSender.class);
        parent = mock(HostProcess.class);
        lenient().when(parent.getScannerParam()).thenReturn(mock(ScannerParam.class));
        lenient().when(parent.getHttpSender()).thenReturn(sender);
        lenient().when(parent.getCutTailProbes()).thenReturn(new CutTailProbes());
        lenient()
                .doAnswer(
                        invocation -> {
                            HttpMessage message = invocation.getArgument(0);
                            requests.add(
                                    message.getRequestHeader().getURI().getEscapedQuery()
                                            + " Referer: "
                                            + message.getRequestHeader()
                                                    .getHeader(HttpRequestHeader.REFERER));
                            message.setResponseHeader(
                                    new HttpResponseHeader("HTTP/1.1 200 OK\r\n\r\n"));
                            message.setResponseBody(page(message));
                            return null;
                        })
                .when(sender)
                .sendAndReceive(any(HttpMessage.class), eq(false));
    }

    private static HttpMessage scanned() throws Exception {
        HttpMessage message =
                new HttpMessage(
                        new URI("https://shop.example/hello?name=Alice&q=shoes&lang=en-GB", true));
        message.getRequestHeader().setHeader(HttpRequestHeader.REFERER, "SafeText");
        message.setResponseHeader(new HttpResponseHeader("HTTP/1.1 200 OK\r\n\r\n"));
        message.setResponseBody(page(message));
        return message;
    }

    private Rule rule() throws Exception {
        Rule rule =
                new Rule(new VariantCutTails(List.of(new VariantURLQuery(), new VariantHeader())));
        rule.init(scanned(), parent);
        return rule;
    }

    @Test
    void shouldAttackOnlyTheValuesWhoseTailTheApplicationCuts() throws Exception {
        // Given
        Rule rule = rule();
        // When
        rule.scan();
        // Then: "name" and the Referer header; "q" comes back whole and "lang" not at all.
        assertThat(rule.attacked, contains("name", HttpRequestHeader.REFERER));
        // One probe each for the two the recorded answer pointed at, none for the others, then
        // the two attacks.
        assertThat(requests, hasSize(4));
        assertThat(requests.get(0), matchesPattern("name=wz[a-z0-9]{7}7&q=shoes&.*SafeText"));
        assertThat(requests.get(1), matchesPattern("name=Alice&q=shoes&.*wz[a-z0-9]{7}7"));
    }

    @Test
    void shouldSendTheAttackWithOneMoreCharacterSoThatItArrivesWhole() throws Exception {
        // Given
        Rule rule = rule();
        // When
        rule.scan();
        // Then
        assertThat(
                requests.get(2),
                containsString("name=%3Cscript%3Ealert%281%29%3C%2Fscript%3Ez&q=shoes"));
        assertThat(requests.get(3), containsString("Referer: " + ATTACK + "z"));
        assertThat(rule.answers, hasSize(2));
        assertThat(rule.answers.get(0), containsString("Hello " + ATTACK + ". "));
        assertThat(rule.answers.get(1), containsString("From " + ATTACK + "Z."));
    }

    @Test
    void shouldShareTheVerdictsWithTheOtherRules() throws Exception {
        // Given
        rule().scan();
        requests.clear();
        Rule other = rule();
        // When
        other.scan();
        // Then: the two attacks, and no probe.
        assertThat(other.attacked, contains("name", HttpRequestHeader.REFERER));
        assertThat(requests, hasSize(2));
    }

    @Test
    void shouldSendNothingForAnApplicationThatCutsNoTail() throws Exception {
        // Given
        HttpMessage message =
                new HttpMessage(new URI("https://shop.example/hello?q=shoes&lang=en-GB", true));
        message.setResponseHeader(new HttpResponseHeader("HTTP/1.1 200 OK\r\n\r\n"));
        message.setResponseBody(page(message));
        Rule rule = new Rule(new VariantCutTails(List.of(new VariantURLQuery())));
        rule.init(message, parent);
        // When
        rule.scan();
        // Then
        assertThat(rule.attacked, is(empty()));
        assertThat(requests, is(empty()));
    }

    @Test
    void shouldNotAttackAValueTheRecordedAnswerPointedAtWhenTheProbeComesBackWhole()
            throws Exception {
        // Given: the page happens to hold "shoe" somewhere, and shows "q" whole.
        HttpMessage message = new HttpMessage(new URI("https://shop.example/hello?q=shoes", true));
        message.setResponseHeader(new HttpResponseHeader("HTTP/1.1 200 OK\r\n\r\n"));
        message.setResponseBody("<p>One shoe left.</p>");
        Rule rule = new Rule(new VariantCutTails(List.of(new VariantURLQuery())));
        rule.init(message, parent);
        // When
        rule.scan();
        // Then: the probe, and no attack.
        assertThat(rule.attacked, is(empty()));
        assertThat(requests, hasSize(1));
    }

    @Test
    void shouldSayInTheAlertThatACharacterFollowedTheAttackAndWhereItWas() throws Exception {
        // Given
        Constant.messages = new I18N(Locale.ENGLISH);
        Rule rule = rule();
        rule.raise = true;
        // When
        rule.scan();
        // Then
        ArgumentCaptor<Alert> raised = ArgumentCaptor.forClass(Alert.class);
        verify(parent, times(2)).alertFound(raised.capture());
        Alert inQuery = raised.getAllValues().get(0);
        Alert inHeader = raised.getAllValues().get(1);
        assertThat(inQuery.getParam(), is(equalTo("name")));
        assertThat(inQuery.getAttack(), is(equalTo(ATTACK)));
        assertThat(
                inQuery.getOtherInfo(),
                is(
                        equalTo(
                                "Rule info.\n\nThe application does not use the last character "
                                        + "of the value of the parameter name, so the request "
                                        + "carried one more character (z) after the attack, which "
                                        + "then arrived whole.")));
        // Where the parameter is, as for any other attack on it.
        assertThat(inQuery.getInputVector(), is(equalTo(new VariantURLQuery().getShortName())));
        assertThat(inHeader.getParam(), is(equalTo(HttpRequestHeader.REFERER)));
        assertThat(inHeader.getInputVector(), is(equalTo(new VariantHeader().getShortName())));
        assertThat(
                inHeader.getOtherInfo(),
                containsString("the value of the parameter " + HttpRequestHeader.REFERER + ","));
    }

    private static class Rule extends AbstractAppParamPlugin {

        final List<String> attacked = new ArrayList<>();
        final List<String> answers = new ArrayList<>();
        boolean raise;
        private final VariantFactory factory;

        Rule(Variant variant) {
            factory = mock(VariantFactory.class);
            lenient().when(factory.createVariants(any(), any())).thenReturn(List.of(variant));
        }

        @Override
        VariantFactory getVariantFactory() {
            return factory;
        }

        @Override
        public void scan(HttpMessage msg, String param, String value) {
            attacked.add(param);
            setParameter(msg, param, ATTACK);
            try {
                sendAndReceive(msg, false);
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
            answers.add(msg.getResponseBody().toString());
            if (raise) {
                newAlert().setAttack(ATTACK).setOtherInfo("Rule info.").setMessage(msg).raise();
            }
        }

        @Override
        public int getId() {
            return 1;
        }

        @Override
        public String getName() {
            return "rule";
        }

        @Override
        public String getDescription() {
            return "";
        }

        @Override
        public int getCategory() {
            return 0;
        }

        @Override
        public String getSolution() {
            return "";
        }

        @Override
        public String getReference() {
            return "";
        }

        @Override
        public void init() {}
    }
}
