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
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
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

/** Unit test for {@link SpiderSignInWatch}. */
class SpiderSignInWatchUnitTest {

    private static final String SITE = "http://shop.example";
    private static final String FORM = "application/x-www-form-urlencoded";

    private AtomicReference<Object> session;
    private SpiderSignInWatch watch;
    private StatsListener stats;

    @BeforeEach
    void setUp() {
        session = new AtomicReference<>(new Object());
        watch = new SpiderSignInWatch(session::get);
        stats = mock(StatsListener.class);
        Stats.addListener(stats);
    }

    @AfterEach
    void cleanUp() {
        Stats.removeListener(stats);
    }

    private static HttpMessage exchange(
            String method, String url, String contentType, String body, String response) {
        try {
            String header = method + " " + url + " HTTP/1.1\r\nHost: shop.example\r\n";
            if (contentType != null) {
                header += "Content-Type: " + contentType + "\r\n";
            }
            HttpMessage message = new HttpMessage(new HttpRequestHeader(header + "\r\n"));
            message.setRequestBody(body);
            message.setResponseHeader(response.replace("\n", "\r\n") + "\r\n\r\n");
            return message;
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    private static HttpMessage get(String path, String response) {
        return exchange("GET", SITE + path, null, "", response);
    }

    private static HttpMessage redirect(String path, String location) {
        return get(path, "HTTP/1.1 302 Found\nLocation: " + location);
    }

    private static HttpMessage page(String path) {
        return get(path, "HTTP/1.1 200 OK");
    }

    private static HttpMessage signIn(String path, String contentType, String body) {
        return exchange(
                "POST",
                SITE + path,
                contentType,
                body,
                "HTTP/1.1 303 See Other\nLocation: /account\nSet-Cookie: session=2; HttpOnly");
    }

    private static HttpMessage signIn() {
        return signIn("/login", FORM, "csrf_token=t&password=ZAP&username=ZAP");
    }

    @Test
    void shouldCountThePagesThatAskedForASignInBeforeOneAndWereNotFetchedSince() {
        // Given
        watch.observe(redirect("/account", "/login?next=/account"));
        watch.observe(page("/catalog"));
        // When
        watch.observe(signIn());
        // Then
        assertThat(watch.unrevisited(), contains(SITE + "/account"));
        verify(stats).counterInc(SpiderSignInWatch.STATS_SIGN_INS);
        verify(stats).counterInc(SpiderSignInWatch.STATS_UNREVISITED, 1);
    }

    @Test
    void shouldCountAPageAgainOnlyUntilTheSpiderFetchesIt() {
        // Given
        watch.observe(redirect("/account", "/login?next=/account"));
        watch.observe(get("/orders", "HTTP/1.1 401 Unauthorized"));
        watch.observe(signIn());
        // When
        watch.observe(page("/account"));
        watch.observe(page("/account"));
        // Then
        assertThat(watch.unrevisited(), contains(SITE + "/orders"));
        verify(stats).counterInc(SpiderSignInWatch.STATS_UNREVISITED, 2);
        verify(stats).counterDec(SpiderSignInWatch.STATS_UNREVISITED);
    }

    @Test
    void shouldFindASignUpThatRedirectsToTheProtectedPage() {
        // Given
        watch.observe(redirect("/shelf/", "/accounts/login/?next=/shelf/"));
        // When
        watch.observe(
                exchange(
                        "POST",
                        SITE + "/accounts/register/",
                        FORM,
                        "csrfmiddlewaretoken=t&username=ZAP&password1=ZAP&password2=ZAP",
                        "HTTP/1.1 302 Found\nLocation: /shelf/\nSet-Cookie: sessionid=1"));
        // Then
        assertThat(watch.unrevisited(), contains(SITE + "/shelf/"));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "HTTP/1.1 401 Unauthorized",
                "HTTP/1.1 403 Forbidden",
                "HTTP/1.1 302 Found\nLocation: /login",
                "HTTP/1.1 303 See Other\nLocation: login",
                "HTTP/1.1 307 Temporary Redirect\nLocation: http://SHOP.example:80/login",
                "HTTP/1.1 302 Found\nLocation: /account/settings"
            })
    void shouldTakeARefusalOrATemporaryRedirectElsewhereOnTheSiteAsASignInWall(String response) {
        // Given
        watch.observe(get("/account", response));
        // When
        watch.observe(signIn());
        // Then
        assertThat(watch.unrevisited(), contains(SITE + "/account"));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "HTTP/1.1 200 OK",
                "HTTP/1.1 404 Not Found",
                "HTTP/1.1 500 Internal Server Error",
                "HTTP/1.1 301 Moved Permanently\nLocation: /login",
                "HTTP/1.1 308 Permanent Redirect\nLocation: /login",
                "HTTP/1.1 302 Found\nLocation: /account/",
                "HTTP/1.1 302 Found\nLocation: /account//",
                "HTTP/1.1 302 Found\nLocation: https://shop.example/login",
                "HTTP/1.1 302 Found\nLocation: http://other.example/login",
                "HTTP/1.1 302 Found\nLocation: http://shop.example:8080/login",
                "HTTP/1.1 302 Found",
                "HTTP/1.1 302 Found\nLocation:  ",
                "HTTP/1.1 302 Found\nLocation: /login\nLocation: /signin",
                "HTTP/1.1 302 Found\nLocation: http://[bad"
            })
    void shouldNotTakeOtherResponsesAsASignInWall(String response) {
        // Given
        watch.observe(get("/account", response));
        // When
        watch.observe(signIn());
        // Then
        assertThat(watch.unrevisited(), is(empty()));
        verify(stats, never()).counterInc(eq(SpiderSignInWatch.STATS_UNREVISITED), anyLong());
        verify(stats, never()).counterInc(SpiderSignInWatch.STATS_SIGN_INS);
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource(
            delimiter = '|',
            value = {
                "multipart|multipart/form-data; boundary=b|--b Content-Disposition: form-data;"
                        + " name=\"user_password\" ZAP --b--",
                "JSON|application/json|{\"login\": \"ZAP\", \"pwd\": \"ZAP\"}",
                "encoded name|" + FORM + "|user=ZAP&p%61ssword=ZAP",
                "no content type||user=ZAP&passcode=1234",
                "password|" + FORM + "|user=ZAP&password=ZAP",
                "user_pass|" + FORM + "|log=ZAP&user_pass=ZAP",
                "userPassword|" + FORM + "|userName=ZAP&userPassword=ZAP",
                "pwd|" + FORM + "|uid=ZAP&pwd=ZAP",
                "upper case|" + FORM + "|USER=ZAP&PASSWD=ZAP",
                "new pass|" + FORM + "|newPass1=ZAP"
            })
    void shouldFindAPasswordFieldInEachKindOfForm(String name, String type, String body) {
        // Given
        watch.observe(redirect("/account", "/login"));
        // When
        watch.observe(signIn("/login", type, body));
        // Then
        assertThat(watch.unrevisited(), contains(SITE + "/account"));
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource(
            delimiter = '|',
            value = {
                "no password field|POST|" + FORM + "|item=2&quantity=1|303|Set-Cookie: s=2",
                "passengers|POST|" + FORM + "|from=CNS&passengers=2|303|Set-Cookie: s=2",
                "passport|POST|" + FORM + "|passport_no=X1&name=ZAP|303|Set-Cookie: s=2",
                "bypass|POST|" + FORM + "|bypass=1|303|Set-Cookie: s=2",
                "compass|POST|" + FORM + "|compassHeading=90|303|Set-Cookie: s=2",
                "password only as a value|POST|" + FORM + "|note=password|303|Set-Cookie: s=2",
                "JSON value|POST|application/json|{\"note\": \"password\"}|303|Set-Cookie: s=2",
                "multipart value|POST|multipart/form-data; boundary=b|--b Content-Disposition:"
                        + " form-data; name=\"note\" password --b--|303|Set-Cookie: s=2",
                "no cookie|POST|" + FORM + "|password=ZAP|303|X-Other: 1",
                "form shown again|POST|" + FORM + "|password=ZAP|200|Set-Cookie: s=2",
                "refused|POST|" + FORM + "|password=ZAP|403|Set-Cookie: s=2",
                "not a POST|PUT|" + FORM + "|password=ZAP|303|Set-Cookie: s=2"
            })
    void shouldNotTakeOtherRequestsAsASignIn(
            String name, String method, String type, String body, int status, String field) {
        // Given
        watch.observe(redirect("/account", "/login"));
        // When
        watch.observe(
                exchange(
                        method,
                        SITE + "/login",
                        type,
                        body,
                        "HTTP/1.1 " + status + " Reason\nLocation: /account\n" + field));
        // Then
        assertThat(watch.unrevisited(), is(empty()));
        verify(stats, never()).counterInc(SpiderSignInWatch.STATS_SIGN_INS);
    }

    @Test
    void shouldReadASignInWithALongJsonValue() {
        // Given
        watch.observe(redirect("/account", "/login"));
        String body = "{\"photo\": \"" + "QUJD".repeat(50_000) + "\", \"password\": \"ZAP\"}";
        // When
        watch.observe(signIn("/login", "application/json", body));
        // Then
        assertThat(watch.unrevisited(), contains(SITE + "/account"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"\\\"", "\"", "\\", "\" "})
    void shouldNotStallOnALongBodyOfQuotes(String piece) {
        // Given
        watch.observe(redirect("/account", "/login"));
        HttpMessage message = signIn("/login", "application/json", "{" + piece.repeat(200_000));
        // When / Then
        assertTimeoutPreemptively(Duration.ofSeconds(5), () -> watch.observe(message));
        assertThat(watch.unrevisited(), is(empty()));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "{\"a\\\"b\": 1, \"password\" : 2}",
                "{\"note\": \"x\", \"user\": {\"pwd\":\"ZAP\"}}",
                "{\"note\": \"ends with a slash \\\\\", \"password\": \"ZAP\"}"
            })
    void shouldFindAPasswordKeyNextToEscapesAndNesting(String body) {
        // Given
        watch.observe(redirect("/account", "/login"));
        // When
        watch.observe(signIn("/login", "application/json", body));
        // Then
        assertThat(watch.unrevisited(), contains(SITE + "/account"));
    }

    @Test
    void shouldNotCountAPageTheSpiderFetchedBeforeItSignedIn() {
        // Given
        watch.observe(redirect("/account", "/login"));
        watch.observe(page("/account"));
        // When
        watch.observe(signIn());
        // Then
        assertThat(watch.unrevisited(), is(empty()));
        verify(stats, never()).counterInc(SpiderSignInWatch.STATS_SIGN_INS);
    }

    @Test
    void shouldCountOnlyTheNewPagesAtALaterSignIn() {
        // Given
        watch.observe(redirect("/account", "/login"));
        watch.observe(signIn());
        watch.observe(redirect("/orders", "/login"));
        watch.observe(redirect("/account", "/login"));
        // When
        watch.observe(signIn());
        watch.observe(signIn());
        // Then
        assertThat(watch.unrevisited(), contains(SITE + "/account", SITE + "/orders"));
        verify(stats, org.mockito.Mockito.times(2))
                .counterInc(SpiderSignInWatch.STATS_UNREVISITED, 1);
        verify(stats, org.mockito.Mockito.times(2)).counterInc(SpiderSignInWatch.STATS_SIGN_INS);
    }

    @Test
    void shouldIgnoreAMessageWithoutAResponse() {
        // Given
        HttpMessage sent = new HttpMessage();
        // When
        watch.observe(sent);
        watch.observe(null);
        // Then
        assertThat(watch.unrevisited(), is(empty()));
    }

    @Test
    void shouldForgetThePagesWhenTheSessionChangesOrIsCleared() {
        // Given
        watch.observe(redirect("/account", "/login"));
        watch.observe(signIn());
        // When
        session.set(new Object());
        // Then
        assertThat(watch.unrevisited(), is(empty()));
        // A wall seen in the old session does not count in the new one.
        watch.observe(redirect("/orders", "/login"));
        watch.clear();
        watch.observe(signIn());
        assertThat(watch.unrevisited(), is(empty()));
    }

    @Test
    void shouldNotCountPagesFromAnEarlierSessionAtASignIn() {
        // Given
        watch.observe(redirect("/account", "/login"));
        session.set(new Object());
        // When
        watch.observe(signIn());
        // Then
        verify(stats, never()).counterInc(SpiderSignInWatch.STATS_SIGN_INS);
        verify(stats, never()).counterInc(eq(SpiderSignInWatch.STATS_UNREVISITED), anyLong());
    }

    @Test
    void shouldCompareTheDefaultPortOfASecureSite() {
        // Given
        watch.observe(
                exchange(
                        "GET",
                        "https://shop.example/account",
                        null,
                        "",
                        "HTTP/1.1 302 Found\nLocation: https://shop.example:443/login"));
        watch.observe(
                exchange(
                        "GET",
                        "https://shop.example/orders",
                        null,
                        "",
                        "HTTP/1.1 302 Found\nLocation: https://shop.example:80/login"));
        // When
        watch.observe(signIn());
        // Then
        assertThat(watch.unrevisited(), contains("https://shop.example/account"));
    }

    @Test
    void shouldKeepAtMostTheLatestPages() {
        // Given
        for (int i = 0; i <= SpiderSignInWatch.MAX_PAGES; i++) {
            watch.observe(redirect("/page/" + i, "/login"));
        }
        // When
        watch.observe(signIn());
        // Then
        List<String> left = watch.unrevisited();
        assertThat(left, hasSize(SpiderSignInWatch.MAX_PAGES));
        assertThat(left.get(0), is(SITE + "/page/1"));
        verify(stats).counterInc(SpiderSignInWatch.STATS_UNREVISITED, SpiderSignInWatch.MAX_PAGES);
    }

    @Test
    void shouldNameAtMostFivePages() {
        // Given
        List<String> pages =
                IntStream.rangeClosed(1, 7).mapToObj(i -> "p" + i).collect(Collectors.toList());
        // When / Then
        assertThat(SpiderSignInWatch.named(pages), is("p1, p2, p3, p4, p5 and 2 more"));
        assertThat(SpiderSignInWatch.named(pages.subList(0, 5)), is("p1, p2, p3, p4, p5"));
        assertThat(SpiderSignInWatch.named(pages.subList(0, 1)), is("p1"));
    }
}
