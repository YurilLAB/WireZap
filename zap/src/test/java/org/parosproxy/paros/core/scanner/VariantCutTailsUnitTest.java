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

import java.util.List;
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

/** Unit test for {@link VariantCutTails}. */
class VariantCutTailsUnitTest extends WithConfigsTest {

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
        message.getRequestHeader().setHeader(HttpRequestHeader.REFERER, "SafeText");
        message.getRequestHeader().setHeader(HttpRequestHeader.COOKIE, "lang=en-GB; theme=dark");
        if (body != null) {
            message.getRequestHeader().setMethod(HttpRequestHeader.POST);
            message.getRequestHeader()
                    .setHeader(HttpHeader.CONTENT_TYPE, "application/x-www-form-urlencoded");
            message.getRequestBody().setBody(body);
        }
        return message;
    }

    private static VariantCutTails all() {
        return new VariantCutTails(
                List.of(
                        new VariantURLQuery(),
                        new VariantFormQuery(),
                        new VariantHeader(),
                        new VariantCookie()));
    }

    private static NameValuePair pair(VariantCutTails variant, String name) {
        return variant.getParamList().stream()
                .filter(pair -> pair.getName().equals(name))
                .findFirst()
                .orElseThrow();
    }

    @Test
    void shouldOfferTheValuesOfItsSourcesWithTheirTypesInOneNumbering() throws Exception {
        // Given
        VariantCutTails variant =
                new VariantCutTails(List.of(new VariantURLQuery(), new VariantFormQuery()));
        // When
        variant.setMessage(message("?q=shoes&page=2", "color=red"));
        // Then
        assertThat(
                variant.getParamList(),
                contains(
                        new NameValuePair(NameValuePair.TYPE_QUERY_STRING, "q", "shoes", 0),
                        new NameValuePair(NameValuePair.TYPE_QUERY_STRING, "page", "2", 1),
                        new NameValuePair(NameValuePair.TYPE_POST_DATA, "color", "red", 2)));
    }

    @Test
    void shouldOfferHeadersAndCookiesToo() throws Exception {
        // Given
        VariantCutTails variant = all();
        // When
        variant.setMessage(message("?q=shoes", null));
        // Then
        assertThat(pair(variant, "q").getType(), is(equalTo(NameValuePair.TYPE_QUERY_STRING)));
        assertThat(
                pair(variant, HttpRequestHeader.REFERER).getType(),
                is(equalTo(NameValuePair.TYPE_HEADER)));
        assertThat(pair(variant, HttpRequestHeader.REFERER).getValue(), is(equalTo("SafeText")));
        assertThat(pair(variant, "theme").getType(), is(equalTo(NameValuePair.TYPE_COOKIE)));
        assertThat(pair(variant, "theme").getValue(), is(equalTo("dark")));
    }

    @Test
    void shouldOfferNothingWithoutSources() throws Exception {
        // Given
        VariantCutTails variant = new VariantCutTails(List.of());
        // When
        variant.setMessage(message("?q=shoes", null));
        // Then
        assertThat(variant.getParamList(), is(empty()));
    }

    @Test
    void shouldAddOneCharacterAfterAQueryAttack() throws Exception {
        // Given
        VariantCutTails variant = all();
        HttpMessage message = message("?q=shoes&page=2", null);
        variant.setMessage(message);
        // When
        variant.setParameter(message, pair(variant, "q"), "q", "<script>alert(1)</script>");
        // Then
        assertThat(
                message.getRequestHeader().getURI().getEscapedQuery(),
                is(equalTo("q=%3Cscript%3Ealert%281%29%3C%2Fscript%3Ez&page=2")));
    }

    @Test
    void shouldAddOneCharacterAfterAFormAttack() throws Exception {
        // Given
        VariantCutTails variant = all();
        HttpMessage message = message("?q=shoes", "color=red&size=9");
        variant.setMessage(message);
        // When
        variant.setParameter(message, pair(variant, "size"), "size", "9' OR '1'='1");
        // Then
        assertThat(
                message.getRequestBody().toString(),
                is(equalTo("color=red&size=9%27+OR+%271%27%3D%271z")));
        assertThat(message.getRequestHeader().getURI().getEscapedQuery(), is(equalTo("q=shoes")));
    }

    @Test
    void shouldAddOneCharacterAfterAHeaderAttack() throws Exception {
        // Given
        VariantCutTails variant = all();
        HttpMessage message = message("?q=shoes", null);
        variant.setMessage(message);
        // When
        variant.setParameter(
                message,
                pair(variant, HttpRequestHeader.REFERER),
                HttpRequestHeader.REFERER,
                "<img src=x>");
        // Then
        assertThat(
                message.getRequestHeader().getHeader(HttpRequestHeader.REFERER),
                is(equalTo("<img src=x>z")));
    }

    @Test
    void shouldAddOneCharacterAfterACookieAttack() throws Exception {
        // Given
        VariantCutTails variant = all();
        HttpMessage message = message("?q=shoes", null);
        variant.setMessage(message);
        // When
        variant.setParameter(message, pair(variant, "theme"), "theme", "light");
        // Then
        assertThat(
                message.getRequestHeader().getHeader(HttpRequestHeader.COOKIE),
                is(equalTo("lang=en-GB; theme=lightz")));
    }

    @Test
    void shouldAddTheCharacterToAnAlreadyEscapedAttackUnchanged() throws Exception {
        // Given
        VariantCutTails variant = all();
        HttpMessage message = message("?q=shoes", null);
        variant.setMessage(message);
        // When
        variant.setEscapedParameter(message, pair(variant, "q"), "q", "%3Cscript%3E");
        // Then
        assertThat(
                message.getRequestHeader().getURI().getEscapedQuery(),
                is(equalTo("q=%3Cscript%3Ez")));
    }

    @Test
    void shouldSetAProbeValueWithNothingAdded() throws Exception {
        // Given
        VariantCutTails variant = all();
        HttpMessage message = message("?q=shoes&page=2", null);
        variant.setMessage(message);
        // When
        variant.setWholeValue(message, pair(variant, "page"), "wzabc12347");
        // Then
        assertThat(
                message.getRequestHeader().getURI().getEscapedQuery(),
                is(equalTo("q=shoes&page=wzabc12347")));
    }

    @Test
    void shouldLeaveARemovedParameterRemoved() throws Exception {
        // Given
        VariantCutTails variant = all();
        HttpMessage message = message("?q=shoes&page=2", null);
        variant.setMessage(message);
        HttpMessage expected = message("?q=shoes&page=2", null);
        VariantURLQuery plain = new VariantURLQuery();
        plain.setMessage(expected);
        plain.setParameter(expected, plain.getParamList().get(1), null, null);
        // When
        variant.setParameter(message, pair(variant, "page"), null, null);
        // Then: as the query's own injection point leaves it, with no character added.
        assertThat(
                message.getRequestHeader().getURI().getEscapedQuery(),
                is(equalTo(expected.getRequestHeader().getURI().getEscapedQuery())));
    }

    @Test
    void shouldNameTheInjectionPointAParameterComesFrom() throws Exception {
        // Given
        VariantCutTails variant = all();
        variant.setMessage(message("?q=shoes", "color=red"));
        // When / Then
        assertThat(
                variant.getShortName(pair(variant, "q")),
                is(equalTo(new VariantURLQuery().getShortName())));
        assertThat(
                variant.getShortName(pair(variant, "color")),
                is(equalTo(new VariantFormQuery().getShortName())));
        assertThat(
                variant.getShortName(pair(variant, HttpRequestHeader.REFERER)),
                is(equalTo(new VariantHeader().getShortName())));
        assertThat(
                variant.getShortName(pair(variant, "theme")),
                is(equalTo(new VariantCookie().getShortName())));
        assertThat(variant.getShortName(null), is(equalTo(variant.getShortName())));
        assertThat(
                variant.getShortName(new NameValuePair(NameValuePair.TYPE_COOKIE, "x", "y", 99)),
                is(equalTo(variant.getShortName())));
    }

    @Test
    void shouldAddOneCharacterAfterAnAttackInAParameterName() throws Exception {
        // Given: the names of the query parameters, as the scan offers them after the values.
        VariantCutTails variant =
                new VariantCutTails(
                        List.of(
                                new VariantURLQuery(),
                                new VariantParameterNames(true, true, false)));
        HttpMessage message = message("?SafeText=BenchmarkTest02324&answer=", null);
        variant.setMessage(message);
        NameValuePair name = variant.getParamList().get(2);
        // When
        variant.setParameter(message, name, "SafeText", "<script>");
        // Then: the value is kept, and the name is the attack with the character added.
        assertThat(name.getName(), is(equalTo("SafeText")));
        assertThat(name.getValue(), is(equalTo("SafeText")));
        assertThat(
                message.getRequestHeader().getURI().getEscapedQuery(),
                is(equalTo("%3Cscript%3Ez=BenchmarkTest02324&answer=")));
        assertThat(variant.isName(name), is(true));
        assertThat(variant.isName(variant.getParamList().get(0)), is(false));
        assertThat(variant.isName(null), is(false));
        assertThat(
                variant.getShortName(name),
                is(equalTo(new VariantParameterNames().getShortName())));
    }

    @Test
    void shouldSetAProbeNameWithNothingAdded() throws Exception {
        // Given
        VariantCutTails variant =
                new VariantCutTails(List.of(new VariantParameterNames(true, true, false)));
        HttpMessage message = message("?SafeText=BenchmarkTest02324", null);
        variant.setMessage(message);
        // When
        variant.setWholeValue(message, variant.getParamList().get(0), "wzabc12347");
        // Then
        assertThat(
                message.getRequestHeader().getURI().getEscapedQuery(),
                is(equalTo("wzabc12347=BenchmarkTest02324")));
    }

    @Test
    void shouldBeOnUnlessTurnedOff() {
        // Given
        ZapXmlConfiguration config = new ZapXmlConfiguration();
        // When / Then
        assertThat(VariantCutTails.isEnabled(null), is(true));
        assertThat(VariantCutTails.isEnabled(config), is(true));
        for (String on : new String[] {"probe", "true", " Probe ", "anything"}) {
            config.setProperty(VariantCutTails.MODE_KEY, on);
            assertThat(on, VariantCutTails.isEnabled(config), is(true));
        }
        for (String off : new String[] {"off", "false", " OFF "}) {
            config.setProperty(VariantCutTails.MODE_KEY, off);
            assertThat(off, VariantCutTails.isEnabled(config), is(false));
        }
    }
}
