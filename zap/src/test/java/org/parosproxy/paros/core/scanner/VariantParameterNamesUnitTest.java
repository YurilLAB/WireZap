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
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;

import org.apache.commons.httpclient.URI;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.model.Session;
import org.parosproxy.paros.network.HtmlParameter;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.zaproxy.zap.WithConfigsTest;
import org.zaproxy.zap.model.StandardParameterParser;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/** Unit test for {@link VariantParameterNames}. */
class VariantParameterNamesUnitTest extends WithConfigsTest {

    @BeforeEach
    void setUpSession() {
        // Lenient: the tests of the option never read a message.
        Session session = mock(Session.class);
        StandardParameterParser parser = new StandardParameterParser();
        lenient().when(session.getUrlParamParser(anyString())).thenReturn(parser);
        lenient().when(session.getFormParamParser(anyString())).thenReturn(parser);
        lenient()
                .when(session.getParameters(any(HttpMessage.class), any(HtmlParameter.Type.class)))
                .thenCallRealMethod();
        lenient().when(model.getSession()).thenReturn(session);
    }

    private static HttpMessage message(String query, String body) throws Exception {
        HttpMessage message = new HttpMessage(new URI("https://shop.example/search" + query, true));
        if (body != null) {
            message.getRequestHeader().setMethod(HttpRequestHeader.POST);
            message.getRequestHeader()
                    .setHeader(HttpHeader.CONTENT_TYPE, "application/x-www-form-urlencoded");
            message.getRequestBody().setBody(body);
        }
        return message;
    }

    private static NameValuePair name(int type, String name, int position) {
        return new NameValuePair(type, name, name, position);
    }

    @Test
    void shouldOfferEachQueryAndBodyNameAsTheValueWithItsSourceType() throws Exception {
        // Given
        VariantParameterNames variant = new VariantParameterNames();
        // When
        variant.setMessage(message("?q=shoes&page=2", "color=red&BenchmarkTest00541=x"));
        // Then
        assertThat(
                variant.getParamList(),
                contains(
                        name(NameValuePair.TYPE_QUERY_STRING, "q", 0),
                        name(NameValuePair.TYPE_QUERY_STRING, "page", 1),
                        name(NameValuePair.TYPE_POST_DATA, "color", 2),
                        name(NameValuePair.TYPE_POST_DATA, "BenchmarkTest00541", 3)));
    }

    @Test
    void shouldNotOfferParametersWithoutAName() throws Exception {
        // Given
        VariantParameterNames variant = new VariantParameterNames();
        // When
        variant.setMessage(message("?=a&b=1", null));
        // Then
        assertThat(variant.getParamList(), contains(name(NameValuePair.TYPE_QUERY_STRING, "b", 0)));
    }

    @Test
    void shouldOfferNothingForARequestWithoutParameters() throws Exception {
        // Given
        VariantParameterNames variant = new VariantParameterNames();
        // When
        variant.setMessage(message("", null));
        // Then
        assertThat(variant.getParamList(), is(empty()));
    }

    @Test
    void shouldPutTheEscapedAttackInPlaceOfAQueryNameAndKeepItsValue() throws Exception {
        // Given
        VariantParameterNames variant = new VariantParameterNames();
        HttpMessage message = message("?q=shoes&page=2", null);
        variant.setMessage(message);
        NameValuePair page = variant.getParamList().get(1);
        // When
        String query = variant.setParameter(message, page, "page", "x' OR \"1\"<y z&=");
        // Then
        assertThat(query, is(equalTo("q=shoes&x%27+OR+%221%22%3Cy+z%26%3D=2")));
        assertThat(
                message.getRequestHeader().getURI().getEscapedQuery(),
                is(equalTo("q=shoes&x%27+OR+%221%22%3Cy+z%26%3D=2")));
    }

    @Test
    void shouldPutAnAlreadyEscapedAttackInPlaceOfANameUnchanged() throws Exception {
        // Given
        VariantParameterNames variant = new VariantParameterNames();
        HttpMessage message = message("?q=shoes", null);
        variant.setMessage(message);
        // When
        String query =
                variant.setEscapedParameter(
                        message, variant.getParamList().get(0), "q", "%3Cscript%3E");
        // Then
        assertThat(query, is(equalTo("%3Cscript%3E=shoes")));
    }

    @Test
    void shouldPutTheAttackInPlaceOfABodyNameAndLeaveTheQueryAlone() throws Exception {
        // Given
        VariantParameterNames variant = new VariantParameterNames();
        HttpMessage message = message("?q=shoes", "SafeText=BenchmarkTest00541&answer=");
        variant.setMessage(message);
        NameValuePair safeText = variant.getParamList().get(1);
        // When
        variant.setParameter(message, safeText, "SafeText", "<script>alert(1)</script>");
        // Then
        assertThat(
                message.getRequestBody().toString(),
                is(equalTo("%3Cscript%3Ealert%281%29%3C%2Fscript%3E=BenchmarkTest00541&answer=")));
        assertThat(message.getRequestHeader().getURI().getEscapedQuery(), is(equalTo("q=shoes")));
    }

    @Test
    void shouldGiveAnEmptyNameForANullAttack() throws Exception {
        // Given
        VariantParameterNames variant = new VariantParameterNames();
        HttpMessage message = message("?q=shoes&page=2", null);
        variant.setMessage(message);
        // When
        String query = variant.setParameter(message, variant.getParamList().get(0), null, null);
        // Then
        assertThat(query, is(equalTo("=shoes&page=2")));
    }

    @Test
    void shouldOfferOnlyQueryNamesWhenBodyNamesAreNotWanted() throws Exception {
        // Given
        VariantParameterNames variant = new VariantParameterNames(true, false, false);
        // When
        variant.setMessage(message("?q=shoes", "color=red"));
        // Then
        assertThat(variant.getParamList(), contains(name(NameValuePair.TYPE_QUERY_STRING, "q", 0)));
    }

    @Test
    void shouldOfferOnlyBodyNamesWhenQueryNamesAreNotWanted() throws Exception {
        // Given
        VariantParameterNames variant = new VariantParameterNames(false, true, false);
        HttpMessage message = message("?q=shoes", "color=red");
        variant.setMessage(message);
        // When
        variant.setParameter(message, variant.getParamList().get(0), "color", "x");
        // Then
        assertThat(
                variant.getParamList(), contains(name(NameValuePair.TYPE_POST_DATA, "color", 0)));
        assertThat(message.getRequestBody().toString(), is(equalTo("x=red")));
    }

    @Test
    void shouldProbeNamesByDefault() {
        assertThat(
                VariantParameterNames.getMode(null), is(equalTo(VariantParameterNames.Mode.PROBE)));
        assertThat(
                VariantParameterNames.getMode(new ZapXmlConfiguration()),
                is(equalTo(VariantParameterNames.Mode.PROBE)));
    }

    @Test
    void shouldReadTheModeOption() {
        for (String[] option :
                new String[][] {
                    {"off", "OFF"},
                    {"false", "OFF"},
                    {"all", "ALL"},
                    {"true", "ALL"},
                    {"probe", "PROBE"},
                    {" Probe ", "PROBE"},
                    {"sometimes", "PROBE"}
                }) {
            // Given
            ZapXmlConfiguration config = new ZapXmlConfiguration();
            config.setProperty(VariantParameterNames.MODE_KEY, option[0]);
            // When / Then
            assertThat(
                    option[0],
                    VariantParameterNames.getMode(config),
                    is(equalTo(VariantParameterNames.Mode.valueOf(option[1]))));
        }
    }

    @Test
    void shouldSayWhetherItsNamesAreProbed() {
        assertThat(new VariantParameterNames().isProbed(), is(false));
        assertThat(new VariantParameterNames(true, true, true).isProbed(), is(true));
    }
}
