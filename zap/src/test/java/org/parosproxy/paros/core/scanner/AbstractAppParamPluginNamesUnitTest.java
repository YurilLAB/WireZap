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
import static org.hamcrest.Matchers.is;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;

import java.util.ArrayList;
import java.util.List;
import org.apache.commons.httpclient.URI;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.model.Session;
import org.parosproxy.paros.network.HtmlParameter;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpResponseHeader;
import org.parosproxy.paros.network.HttpSender;
import org.zaproxy.zap.WithConfigsTest;
import org.zaproxy.zap.extension.ascan.VariantFactory;
import org.zaproxy.zap.model.StandardParameterParser;

/** Unit test for the probed parameter names of {@link AbstractAppParamPlugin}. */
class AbstractAppParamPluginNamesUnitTest extends WithConfigsTest {

    private HostProcess parent;
    private final List<String> requests = new ArrayList<>();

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
        lenient().when(parent.getParameterNameProbes()).thenReturn(new ParameterNameProbes());
        // The application reads "q" by its name, and uses as data the name of the parameter
        // whose value is "echo" (as the OWASP Benchmark's parameter-name cases do).
        lenient()
                .doAnswer(
                        invocation -> {
                            HttpMessage message = invocation.getArgument(0);
                            String query = message.getRequestHeader().getURI().getEscapedQuery();
                            requests.add(query);
                            StringBuilder body = new StringBuilder("<p>");
                            for (String pair : query.split("&")) {
                                String[] nameValue = pair.split("=", 2);
                                if (nameValue[0].equals("q")) {
                                    body.append("Results for ").append(nameValue[1]);
                                } else if (nameValue.length == 2 && nameValue[1].equals("echo")) {
                                    body.append(" Field ").append(nameValue[0]);
                                }
                            }
                            message.setResponseHeader(
                                    new HttpResponseHeader("HTTP/1.1 200 OK\r\n\r\n"));
                            message.setResponseBody(body.append("</p>").toString());
                            return null;
                        })
                .when(sender)
                .sendAndReceive(any(HttpMessage.class), eq(false));
    }

    private Rule rule(boolean probed) throws Exception {
        Rule rule = new Rule(new VariantParameterNames(true, true, probed));
        rule.init(
                new HttpMessage(new URI("https://shop.example/search?q=shoes&field=echo", true)),
                parent);
        return rule;
    }

    @Test
    void shouldAttackOnlyTheNamesTheApplicationReadsAsData() throws Exception {
        // Given
        Rule rule = rule(true);
        // When
        rule.scan();
        // Then
        assertThat(rule.attacked, is(equalTo(List.of("field"))));
        // Three probes for "q" (same answers), one for "field" (its name comes back).
        assertThat(requests.size(), is(equalTo(4)));
    }

    @Test
    void shouldShareTheVerdictsWithTheOtherRules() throws Exception {
        // Given
        rule(true).scan();
        requests.clear();
        Rule other = rule(true);
        // When
        other.scan();
        // Then
        assertThat(other.attacked, is(equalTo(List.of("field"))));
        assertThat(requests.size(), is(equalTo(0)));
    }

    @Test
    void shouldAttackEveryNameWithoutProbesWhenAllAreWanted() throws Exception {
        // Given
        Rule rule = rule(false);
        // When
        rule.scan();
        // Then
        assertThat(rule.attacked, is(equalTo(List.of("q", "field"))));
        assertThat(requests.size(), is(equalTo(0)));
    }

    private static class Rule extends AbstractAppParamPlugin {

        final List<String> attacked = new ArrayList<>();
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
