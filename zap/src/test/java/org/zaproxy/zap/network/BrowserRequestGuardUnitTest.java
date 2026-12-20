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
package org.zaproxy.zap.network;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import org.apache.commons.httpclient.URI;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.zaproxy.zap.utils.Stats;
import org.zaproxy.zap.utils.StatsListener;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/** Unit test for {@link BrowserRequestGuard}. */
class BrowserRequestGuardUnitTest {

    private static final Pattern SIGN_OUT =
            Pattern.compile(
                    "https://clinic\\.test/portal/sign-out(?:[?#].*)?", Pattern.CASE_INSENSITIVE);

    private StatsListener stats;
    private List<String> asked;
    private BrowserRequestGuard guard;

    @BeforeEach
    void setUp() {
        stats = mock(StatsListener.class);
        Stats.addListener(stats);
        asked = new ArrayList<>();
        guard =
                new BrowserRequestGuard(
                        url -> {
                            asked.add(url);
                            return SIGN_OUT.matcher(url).matches();
                        });
    }

    @AfterEach
    void tearDown() {
        Stats.removeListener(stats);
    }

    @Test
    void shouldRefuseABrowserRequestToAnExcludedUrl() throws Exception {
        // Given
        HttpMessage request = fromBrowser("GET", "https://clinic.test/portal/sign-out");
        // When
        BrowserRequestGuard.RefusedRequestException refusal =
                assertThrows(
                        BrowserRequestGuard.RefusedRequestException.class,
                        () -> guard.check(request));
        // Then
        assertThat(refusal, is(notNullValue()));
        assertThat(refusal.getUrl(), is("https://clinic.test/portal/sign-out"));
        assertThat(refusal.getMessage(), containsString("https://clinic.test/portal/sign-out"));
        assertThat(guard.getRefused(), is(1L));
        verify(stats).counterInc(BrowserRequestGuard.STATS_REFUSED);
    }

    @Test
    void shouldRefuseAsAnIoExceptionSoTheServerAnswersWithAnErrorPage() {
        // Given
        HttpMessage request = fromBrowser("GET", "https://clinic.test/portal/sign-out");
        // When / Then
        assertThrows(IOException.class, () -> guard.check(request));
    }

    @Test
    void shouldRefuseEveryMethod() {
        for (String method : List.of("POST", "HEAD", "PUT", "DELETE", "OPTIONS")) {
            HttpMessage request = fromBrowser(method, "https://clinic.test/portal/sign-out");
            assertThrows(
                    BrowserRequestGuard.RefusedRequestException.class, () -> guard.check(request));
        }
        assertThat(guard.getRefused(), is(5L));
    }

    @Test
    void shouldNotCheckTheScanRulesOwnRequests() throws Exception {
        // Given: a rule builds its message, which never reached a ZAP server.
        HttpMessage request = new HttpMessage(new URI("https://clinic.test/portal/sign-out", true));
        // When
        guard.check(request);
        // Then
        assertThat(asked, is(empty()));
        assertThat(guard.getRefused(), is(0L));
        verify(stats, never()).counterInc(BrowserRequestGuard.STATS_REFUSED);
    }

    @Test
    void shouldLetBrowserRequestsToOtherUrlsThrough() {
        // Given
        HttpMessage request = fromBrowser("GET", "https://clinic.test/portal/records?id=1");
        // When / Then
        assertDoesNotThrow(() -> guard.check(request));
        assertThat(asked, contains("https://clinic.test/portal/records?id=1"));
        verify(stats, never()).counterInc(BrowserRequestGuard.STATS_REFUSED);
    }

    @Test
    void shouldLetThirdPartyResourcesThrough() {
        // Given: a page's scripts from another site are outside the context, not excluded.
        HttpMessage request = fromBrowser("GET", "https://cdn.test/lib/app.min.js");
        // When / Then
        assertDoesNotThrow(() -> guard.check(request));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "https://clinic.test/portal/sign-out?next=%2F",
                "https://CLINIC.test/portal/sign-out",
                "HTTPS://clinic.TEST/portal/sign-out",
                "https://clinic.test:443/portal/sign-out",
                "https://clinic.test:0443/portal/sign-out",
                "https://clinic.test/portal/sign%2Dout",
                "https://clinic.test/portal/sign%2dout",
                "https://clinic.test/portal/%73ign-out",
                "https://clinic.test/%70ortal/sign-out",
                "https://clinic.test/portal/./sign-out",
                "https://clinic.test/portal/records/../sign-out",
                "https://clinic.test/portal/records/%2E%2E/sign-out",
                "https://clinic.test/portal/records/.%2e/sign-out",
                "https://clinic.test/../portal/sign-out",
                "https://clinic.test/a/b/../../portal/sign-out",
                "https://clinic.test/portal/sign-out;jsessionid=AB12",
                "https://clinic.test/portal;v=1/sign-out",
                "https://clinic.test/a/..;/portal/sign-out",
                "https://clinic.test/portal/sign-out;?next=/"
            })
    void shouldRefuseEquivalentFormsOfAnExcludedUrl(String url) {
        // Given
        HttpMessage request = fromBrowser("GET", url);
        // When / Then
        assertThrows(BrowserRequestGuard.RefusedRequestException.class, () -> guard.check(request));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "https://clinic.test/portal/sign-outline",
                "https://clinic.test/portal/sign-out/more",
                "https://clinic.test/portal/sign%252Dout",
                "https://clinic.test/portal/sign%2Fout",
                "https://clinic.test/portal%2Fsign-out",
                "https://clinic.test:8443/portal/sign-out",
                "http://clinic.test/portal/sign-out",
                "https://clinic.test.example/portal/sign-out",
                "https://clinic.test/portal/sign-in",
                "https://clinic.test/sign-out",
                "https://clinic.test/portal/sign_out"
            })
    void shouldLetLookalikesOfAnExcludedUrlThrough(String url) {
        // Given
        HttpMessage request = fromBrowser("GET", url);
        // When / Then
        assertDoesNotThrow(() -> guard.check(request));
    }

    @Test
    void shouldAskOnceForAUrlAlreadyInNormalForm() {
        // Given
        HttpMessage request = fromBrowser("GET", "https://clinic.test/portal/records?id=1");
        // When
        assertDoesNotThrow(() -> guard.check(request));
        // Then
        assertThat(asked, contains("https://clinic.test/portal/records?id=1"));
    }

    @Test
    void shouldAskForTheUrlAsSentThenItsNormalForms() {
        // Given
        HttpMessage request =
                fromBrowser("GET", "https://Clinic.test:443/x/%2e%2e/portal;a=1/records");
        // When
        assertDoesNotThrow(() -> guard.check(request));
        // Then
        assertThat(
                asked,
                contains(
                        "https://Clinic.test:443/x/%2e%2e/portal;a=1/records",
                        "https://clinic.test/portal;a=1/records",
                        "https://clinic.test/portal/records"));
    }

    @Test
    void shouldStopAtTheFirstExcludedForm() {
        // Given
        HttpMessage request = fromBrowser("GET", "https://clinic.test/portal/sign-out");
        // When
        assertThrows(BrowserRequestGuard.RefusedRequestException.class, () -> guard.check(request));
        // Then
        assertThat(asked, contains("https://clinic.test/portal/sign-out"));
    }

    @Test
    void shouldCountEveryRefusal() {
        // Given
        int requests = BrowserRequestGuard.MAX_LOGGED * 3;
        // When
        for (int i = 0; i < requests; i++) {
            HttpMessage request =
                    fromBrowser("GET", "https://clinic.test/portal/sign-out?visit=" + i);
            assertThrows(
                    BrowserRequestGuard.RefusedRequestException.class, () -> guard.check(request));
        }
        // Then
        assertThat(guard.getRefused(), is((long) requests));
        verify(stats, times(requests)).counterInc(BrowserRequestGuard.STATS_REFUSED);
    }

    @Test
    void shouldCreateAGuardByDefault() {
        assertThat(BrowserRequestGuard.create(null, url -> true), is(notNullValue()));
        assertThat(
                BrowserRequestGuard.create(new ZapXmlConfiguration(), url -> true),
                is(notNullValue()));
    }

    @Test
    void shouldCreateNoGuardWhenTheConfigurationTurnsItOff() {
        // Given
        ZapXmlConfiguration config = new ZapXmlConfiguration();
        config.setProperty(BrowserRequestGuard.ENABLED_KEY, "false");
        // When / Then
        assertThat(BrowserRequestGuard.create(config, url -> true), is(nullValue()));
    }

    @Test
    void shouldKeepTheGuardWhenTheConfigurationValueIsNotABoolean() {
        // Given
        ZapXmlConfiguration config = new ZapXmlConfiguration();
        config.setProperty(BrowserRequestGuard.ENABLED_KEY, "sometimes");
        // When
        BrowserRequestGuard created = BrowserRequestGuard.create(config, url -> true);
        // Then
        assertThat(created, is(notNullValue()));
    }

    @Test
    void shouldUseThePredicateItWasCreatedWith() {
        // Given
        Predicate<String> everything = url -> true;
        BrowserRequestGuard created = BrowserRequestGuard.create(null, everything);
        HttpMessage request = fromBrowser("GET", "https://clinic.test/");
        // When / Then
        assertThrows(
                BrowserRequestGuard.RefusedRequestException.class, () -> created.check(request));
    }

    @ParameterizedTest
    @CsvSource({
        "/a/b/c/./../../g, /a/g",
        "mid/content=5/../6, mid/6",
        "/a/b/c/., /a/b/c/",
        "/a/b/c/.., /a/b/",
        "/./a, /a",
        "/../a, /a",
        "/.., /",
        "../a, a",
        "./a, a",
        "., ''",
        "/a/.b/..c/, /a/.b/..c/",
        "/a//../b, /a/b",
        "'', ''"
    })
    void shouldRemoveDotSegmentsAsRfc3986Does(String path, String expected) {
        assertThat(BrowserRequestGuard.removeDotSegments(path), is(expected));
    }

    @ParameterizedTest
    @CsvSource({
        "%7e, ~",
        "%41%62%30, Ab0",
        "%2d%2E%5F, -._",
        "%2f, %2F",
        "%3b, %3B",
        "%25, %25",
        "%zz, %zz",
        "%, %",
        "a%2, a%2",
        "%c3%a9, %C3%A9",
        "plain, plain"
    })
    void shouldDecodeOnlyUnreservedPercentEncodings(String text, String expected) {
        assertThat(BrowserRequestGuard.percent(text), is(expected));
    }

    @ParameterizedTest
    @CsvSource({
        "http://Host.Test:80, http://host.test/",
        "HTTPS://host.test:443/a, https://host.test/a",
        "Http://host.test/a, http://host.test/a",
        "https://host.test:0443/a, https://host.test/a",
        "http://host.test:0080/a, http://host.test/a",
        "http://host.test:000/a, http://host.test:0/a",
        "http://host.test:08080/a, http://host.test:8080/a",
        "https://host.test:443/a, https://host.test/a",
        "https://host.test:8443/a, https://host.test:8443/a",
        "http://host.test:/a, http://host.test/a",
        "ws://host.test:80/a, ws://host.test/a",
        "wss://host.test:443/a, wss://host.test/a",
        "ftp://host.test:21/a, ftp://host.test:21/a",
        "http://[::1]:80/a, http://[::1]/a",
        "http://[::1]/a, http://[::1]/a",
        "http://user@host.test:80/a, http://user@host.test/a",
        "http://host.test/a?b=%7e#frag, http://host.test/a?b=~",
        "mailto:someone@example.org, mailto:someone@example.org",
        "not a url, not a url"
    })
    void shouldNormalizeUrls(String url, String expected) {
        assertThat(BrowserRequestGuard.normalize(url, false), is(expected));
    }

    @Test
    void shouldListEachFormOnce() {
        assertThat(
                BrowserRequestGuard.forms("https://clinic.test/a"),
                contains("https://clinic.test/a"));
        assertThat(
                BrowserRequestGuard.forms("https://clinic.test/a;b"),
                contains("https://clinic.test/a;b", "https://clinic.test/a"));
    }

    private static HttpMessage fromBrowser(String method, String url) {
        try {
            HttpMessage message = new HttpMessage(new URI(url, true));
            message.getRequestHeader().setMethod(method);
            message.getRequestHeader().setLocalAddress(new InetSocketAddress("127.0.0.1", 41234));
            return message;
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    @Test
    void shouldReadTheMethodFromTheHeader() {
        // A sanity check of the test's own helper.
        HttpRequestHeader header = fromBrowser("POST", "https://clinic.test/").getRequestHeader();
        assertThat(header.getMethod(), is("POST"));
        assertThat(header.getLocalAddress(), is(notNullValue()));
    }
}
