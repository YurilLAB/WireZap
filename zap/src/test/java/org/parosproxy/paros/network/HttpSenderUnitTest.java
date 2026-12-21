/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2022 The ZAP Development Team
 * Changes made for WireZap are copyright The WireZap Development Team.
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
package org.parosproxy.paros.network;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.instanceOf;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import org.apache.commons.httpclient.Cookie;
import org.apache.commons.httpclient.URI;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.zaproxy.zap.network.BrowserRequestGuard;
import org.zaproxy.zap.network.CrawlResponseReuse;
import org.zaproxy.zap.network.HttpRequestConfig;
import org.zaproxy.zap.network.HttpSenderContext;
import org.zaproxy.zap.network.HttpSenderImpl;
import org.zaproxy.zap.network.HttpSenderListener;
import org.zaproxy.zap.network.SpiderSignInWatch;
import org.zaproxy.zap.session.SessionHttpState;
import org.zaproxy.zap.users.User;
import org.zaproxy.zap.utils.Stats;
import org.zaproxy.zap.utils.StatsListener;

/** Unit test for {@link HttpSender}. */
class HttpSenderUnitTest {

    private HttpMessage msg;
    private HttpSenderImpl<HttpSenderContext> impl;
    private org.zaproxy.zap.utils.I18N messages;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setup() {
        impl = mock(HttpSenderImpl.class);
        HttpSender.setImpl(impl);
        // The crawl inventory reads the session, which a test before may have left without the
        // messages it is built with: each test has its own.
        messages = org.parosproxy.paros.Constant.messages;
        org.zaproxy.zap.WithConfigsTest.setUpConstantMessages();
    }

    @Test
    void shouldRestoreSavedStateAfterRemovingImplementation() {
        // Given
        Object state = mock(Object.class);
        given(impl.saveState()).willReturn(state);
        HttpSenderImpl<?> otherImpl = mock(HttpSenderImpl.class);
        // When
        HttpSender.setImpl(null);
        HttpSender.setImpl(otherImpl);
        // Then
        verify(otherImpl).restoreState(state);
    }

    @Test
    void shouldRestoreSavedStateReplacingImplementation() {
        // Given
        Object state = mock(Object.class);
        given(impl.saveState()).willReturn(state);
        HttpSenderImpl<?> otherImpl = mock(HttpSenderImpl.class);
        // When
        HttpSender.setImpl(otherImpl);
        // Then
        verify(otherImpl).restoreState(state);
    }

    @Test
    void shouldUseAndSendWithCreatedContext() throws IOException {
        // Given
        HttpSenderContext createdCtx = mock(HttpSenderContext.class);
        given(impl.createContext(any(), anyInt())).willReturn(createdCtx);
        // When
        HttpSender httpSender = new HttpSender(1);
        httpSender.sendAndReceive(msg);
        // Then
        verify(impl).createContext(httpSender, 1);
        verify(impl).getContext(httpSender);
        verify(impl).sendAndReceive(eq(createdCtx), any(), eq(msg), eq(null));
    }

    @Test
    void shouldUseAndSendWithGetContext() throws IOException {
        // Given
        HttpSenderContext createdCtx = mock(HttpSenderContext.class);
        given(impl.createContext(any(), anyInt())).willReturn(createdCtx);
        HttpSenderContext getCtx = mock(HttpSenderContext.class);
        given(impl.getContext(any())).willReturn(getCtx);
        // When
        HttpSender httpSender = new HttpSender(1);
        httpSender.sendAndReceive(msg);
        // Then
        verify(impl).createContext(httpSender, 1);
        verify(impl, times(3)).getContext(httpSender);
        verify(impl).sendAndReceive(eq(httpSender), any(), eq(msg), eq(null));
    }

    @Test
    void shouldAnswerARepeatedCrawlRequestWithoutSendingIt() throws Exception {
        // Given
        FakeImpl fake = useFake();
        String url = url();
        HttpSender spider = new HttpSender(HttpSender.SPIDER_INITIATOR);
        HttpSender crawler = new HttpSender(HttpSender.CLIENT_SPIDER_INITIATOR);
        HttpMessage spiderRepeat = new HttpMessage(new URI(url, true));
        HttpMessage[] navigations = new HttpMessage[4];
        for (int i = 0; i < navigations.length; i++) {
            navigations[i] = navigation(url);
        }
        fake.explicitLifetime = true;
        // When
        spider.sendAndReceive(new HttpMessage(new URI(url, true)));
        spider.sendAndReceive(spiderRepeat);
        crawler.sendAndReceive(navigations[0]);
        crawler.sendAndReceive(navigations[1]);
        new HttpSender(HttpSender.PROXY_INITIATOR)
                .sendAndReceive(new HttpMessage(new URI(url, true)));
        // The sender writes a download to the file itself, so it always asks the target.
        crawler.sendAndReceive(navigations[2], Path.of("download"));
        // Then
        assertThat(fake.sent.get(), is(4));
        assertThat(spiderRepeat.getResponseBody().toString(), is("page"));
        assertThat(spiderRepeat.isResponseFromTargetHost(), is(false));
        assertThat(navigations[0].isResponseFromTargetHost(), is(true));
        assertThat(navigations[1].getResponseBody().toString(), is("page"));
        assertThat(navigations[1].isResponseFromTargetHost(), is(false));
        assertThat(navigations[2].isResponseFromTargetHost(), is(true));
    }

    @Test
    void shouldNotGiveAResponseToASenderWithAnotherCookieJar() throws Exception {
        // A3: the Spider add-on gives each scan a cookie jar of its own (global state off, cookies
        // accepted). The jar's cookies are added when sent, so they are not in the request seen
        // here: a response one scan received must not answer another scan.
        FakeImpl fake = useFake();
        fake.explicitLifetime = true;
        String url = url();
        HttpSender first = new HttpSender(HttpSender.SPIDER_INITIATOR);
        first.setUseGlobalState(false);
        HttpSender second = new HttpSender(HttpSender.SPIDER_INITIATOR);
        second.setUseGlobalState(false);
        first.sendAndReceive(navigation(url));
        // When
        second.sendAndReceive(navigation(url));
        // Then
        assertThat(fake.sent.get(), is(2));
        // Each still reuses what it received itself.
        first.sendAndReceive(navigation(url));
        second.sendAndReceive(navigation(url));
        assertThat(fake.sent.get(), is(2));
    }

    @Test
    void shouldShareResponsesBetweenSendersThatAddNoCookies() throws Exception {
        FakeImpl fake = useFake();
        fake.explicitLifetime = true;
        String url = url();
        HttpSender first = new HttpSender(HttpSender.SPIDER_INITIATOR);
        HttpSender second = new HttpSender(HttpSender.SPIDER_INITIATOR);
        second.setUseGlobalState(false);
        second.setUseCookies(false);
        first.sendAndReceive(navigation(url));
        // When
        second.sendAndReceive(navigation(url));
        // Then
        assertThat(fake.sent.get(), is(1));
    }

    @Test
    void shouldNotifyTheListenersOfAReusedExchangeInTheirOrder() throws Exception {
        // Given
        FakeImpl fake = useFake();
        List<String> events = new ArrayList<>();
        HttpSenderListener late = recorder("late", 5, events);
        HttpSenderListener early = recorder("early", -5, events);
        HttpSenderListener failing = listener(0, msg -> fail(), msg -> fail());
        String url = url();
        HttpSender crawler = new HttpSender(HttpSender.CLIENT_SPIDER_INITIATOR);
        try {
            HttpSender.addListener(late);
            HttpSender.addListener(failing);
            HttpSender.addListener(early);
            fake.explicitLifetime = true;
            crawler.sendAndReceive(navigation(url));
            events.clear();
            HttpMessage reused = navigation(url);
            // When
            crawler.sendAndReceive(reused);
            // Then
            assertThat(fake.sent.get(), is(1));
            assertThat(
                    events,
                    contains(
                            "early request 18",
                            "late request 18",
                            "early response page target=false age=0",
                            "late response page target=false age=0"));
            assertThat(reused.getResponseBody().toString(), is("page"));
        } finally {
            HttpSender.removeListener(late);
            HttpSender.removeListener(failing);
            HttpSender.removeListener(early);
        }
    }

    @Test
    void shouldStoreTheResponseBeforeTheListenersChangeIt() throws Exception {
        // Given
        FakeImpl fake = useFake();
        HttpSenderListener appender =
                listener(
                        0,
                        msg -> {},
                        msg -> msg.setResponseBody(msg.getResponseBody().toString() + "+"));
        String url = url();
        HttpSender crawler = new HttpSender(HttpSender.CLIENT_SPIDER_INITIATOR);
        try {
            HttpSender.addListener(appender);
            fake.explicitLifetime = true;
            HttpMessage first = navigation(url);
            crawler.sendAndReceive(first);
            HttpMessage reused = navigation(url);
            // When
            crawler.sendAndReceive(reused);
            // Then
            assertThat(fake.sent.get(), is(1));
            assertThat(first.getResponseBody().toString(), is("page+"));
            assertThat(reused.getResponseBody().toString(), is("page+"));
        } finally {
            HttpSender.removeListener(appender);
        }
    }

    @Test
    void shouldSendARequestTheListenersChangedAndNotifyThemOnce() throws Exception {
        // Given
        FakeImpl fake = useFake();
        AtomicInteger token = new AtomicInteger();
        AtomicInteger requests = new AtomicInteger();
        AtomicInteger responses = new AtomicInteger();
        HttpSenderListener tokens =
                listener(
                        0,
                        msg -> {
                            requests.incrementAndGet();
                            // The third request carries a new token.
                            msg.getRequestHeader()
                                    .setHeader(
                                            "Authorization",
                                            "Bearer " + Math.max(1, token.incrementAndGet() - 1));
                        },
                        msg -> responses.incrementAndGet());
        String url = url();
        HttpSender crawler = new HttpSender(HttpSender.CLIENT_SPIDER_INITIATOR);
        try {
            HttpSender.addListener(tokens);
            fake.explicitLifetime = true;
            crawler.sendAndReceive(navigation(url));
            HttpMessage same = navigation(url);
            crawler.sendAndReceive(same);
            HttpMessage changed = navigation(url);
            // When
            crawler.sendAndReceive(changed);
            // Then
            assertThat(same.isResponseFromTargetHost(), is(false));
            assertThat(fake.sent.get(), is(2));
            assertThat(fake.configs.get(1).isNotifyListeners(), is(false));
            assertThat(changed.isResponseFromTargetHost(), is(true));
            assertThat(changed.getRequestHeader().getHeader("Authorization"), is("Bearer 2"));
            assertThat(requests.get(), is(3));
            assertThat(responses.get(), is(3));
        } finally {
            HttpSender.removeListener(tokens);
        }
    }

    @Test
    void shouldTellTheListenersOfAFailureOfARequestTheyChanged() throws Exception {
        // Given
        FakeImpl fake = useFake();
        AtomicInteger token = new AtomicInteger();
        List<String> events = new ArrayList<>();
        HttpSenderListener tokens =
                new HttpSenderListener() {
                    @Override
                    public int getListenerOrder() {
                        return 0;
                    }

                    @Override
                    public void onHttpRequestSend(HttpMessage msg, int initiator, HttpSender s) {
                        msg.getRequestHeader()
                                .setHeader("Authorization", "Bearer " + token.incrementAndGet());
                    }

                    @Override
                    public void onHttpResponseReceive(
                            HttpMessage msg, int initiator, HttpSender s) {
                        events.add("response");
                    }

                    @Override
                    public void onHttpSendFailed(
                            HttpMessage msg, int initiator, HttpSender s, IOException cause) {
                        events.add("failed " + cause.getMessage());
                    }
                };
        String url = url();
        HttpSender crawler = new HttpSender(HttpSender.CLIENT_SPIDER_INITIATOR);
        try {
            HttpSender.addListener(tokens);
            fake.explicitLifetime = true;
            crawler.sendAndReceive(navigation(url));
            events.clear();
            fake.failure = new IOException("reset");
            // When
            IOException thrown =
                    assertThrows(IOException.class, () -> crawler.sendAndReceive(navigation(url)));
            // Then
            assertThat(thrown.getMessage(), is("reset"));
            assertThat(events, contains("failed reset", "response"));
        } finally {
            HttpSender.removeListener(tokens);
        }
    }

    @Test
    void shouldNotNotifyTheListenersOfWhatTheySendWhileToldOfAReusedExchange() throws Exception {
        // Given
        FakeImpl fake = useFake();
        AtomicInteger notified = new AtomicInteger();
        HttpSender proxy = new HttpSender(HttpSender.PROXY_INITIATOR);
        proxy.setFollowRedirect(true);
        String url = url();
        // Sends another request each time it is told of one: without care, this never ends.
        HttpSenderListener chatty =
                listener(
                        0,
                        msg -> {
                            notified.incrementAndGet();
                            try {
                                proxy.sendAndReceive(new HttpMessage(new URI(url + "/log", true)));
                            } catch (IOException e) {
                                throw new AssertionError(e);
                            }
                        },
                        msg -> {});
        HttpSender crawler = new HttpSender(HttpSender.CLIENT_SPIDER_INITIATOR);
        try {
            HttpSender.addListener(chatty);
            fake.explicitLifetime = true;
            crawler.sendAndReceive(navigation(url));
            // When
            crawler.sendAndReceive(navigation(url));
            // Then
            assertThat(notified.get(), is(2));
            // One crawl request and two of the listener's.
            assertThat(fake.sent.get(), is(3));
            assertThat(fake.configs.get(1).isNotifyListeners(), is(true));
            assertThat(fake.configs.get(2).isNotifyListeners(), is(false));
            // It keeps the sender's other settings.
            assertThat(fake.configs.get(2).isFollowRedirects(), is(true));
        } finally {
            HttpSender.removeListener(chatty);
        }
    }

    @Test
    void shouldSendACrawlRequestAListenerSendsWhileToldOfAnotherExchange() throws Exception {
        // Given
        FakeImpl fake = useFake();
        fake.explicitLifetime = true;
        String url = url();
        String other = url + "/other";
        HttpSender crawler = new HttpSender(HttpSender.CLIENT_SPIDER_INITIATOR);
        HttpSender nested = new HttpSender(HttpSender.CLIENT_SPIDER_INITIATOR);
        crawler.sendAndReceive(navigation(other));
        List<String> told = new ArrayList<>();
        List<Boolean> nestedFromTarget = new ArrayList<>();
        HttpSenderListener listener =
                listener(
                        0,
                        msg -> {
                            String uri = msg.getRequestHeader().getURI().toString();
                            told.add(uri);
                            if (uri.equals(url)) {
                                try {
                                    HttpMessage inner = navigation(other);
                                    nested.sendAndReceive(inner);
                                    nestedFromTarget.add(inner.isResponseFromTargetHost());
                                } catch (IOException e) {
                                    throw new AssertionError(e);
                                }
                            }
                        },
                        msg -> {});
        try {
            HttpSender.addListener(listener);
            // When
            crawler.sendAndReceive(navigation(url));
            // Then
            assertThat(told, contains(url));
            assertThat(nestedFromTarget, contains(true));
            assertThat(fake.sent.get(), is(3));
        } finally {
            HttpSender.removeListener(listener);
        }
    }

    @Test
    void shouldSendARequestWhoseCopyAListenerMadeStaleWhileTold() throws Exception {
        // Given a stored page, and a listener that signs in when told of the next request.
        FakeImpl fake = useFake();
        fake.explicitLifetime = true;
        String url = url();
        HttpSender crawler = new HttpSender(HttpSender.CLIENT_SPIDER_INITIATOR);
        HttpSender proxy = new HttpSender(HttpSender.PROXY_INITIATOR);
        crawler.sendAndReceive(navigation(url));
        List<String> told = new ArrayList<>();
        HttpSenderListener signIn =
                listener(
                        0,
                        msg -> {
                            told.add("request " + msg.getRequestHeader().getMethod());
                            if (told.size() == 1) {
                                try {
                                    HttpMessage post =
                                            new HttpMessage(new URI(url + "/sign-in", true));
                                    post.getRequestHeader().setMethod(HttpRequestHeader.POST);
                                    fake.body = "signed in";
                                    proxy.sendAndReceive(post);
                                } catch (IOException e) {
                                    throw new AssertionError(e);
                                }
                            }
                        },
                        msg -> told.add("response " + msg.getResponseBody()));
        HttpMessage repeat = navigation(url);
        try {
            HttpSender.addListener(signIn);
            // When
            crawler.sendAndReceive(repeat);
        } finally {
            HttpSender.removeListener(signIn);
        }
        // Then the request reached the target after the change, and the listeners were told once.
        assertThat(repeat.getResponseBody().toString(), is("signed in"));
        assertThat(repeat.isResponseFromTargetHost(), is(true));
        assertThat(told, contains("request GET", "response signed in"));
        assertThat(fake.sent.get(), is(3));
    }

    @Test
    void shouldNotTellListenersOfAReusedExchangeWhenTheRequestSaysNotTo() throws Exception {
        // Given
        FakeImpl fake = useFake();
        List<String> events = new ArrayList<>();
        HttpSenderListener recording = recorder("only", 0, events);
        String url = url();
        HttpSender crawler = new HttpSender(HttpSender.CLIENT_SPIDER_INITIATOR);
        try {
            HttpSender.addListener(recording);
            fake.explicitLifetime = true;
            crawler.sendAndReceive(navigation(url));
            events.clear();
            HttpMessage quiet = navigation(url);
            // When
            crawler.sendAndReceive(
                    quiet, HttpRequestConfig.builder().setNotifyListeners(false).build());
            // Then
            assertThat(fake.sent.get(), is(1));
            assertThat(quiet.getResponseBody().toString(), is("page"));
            assertThat(events, is(List.of()));
        } finally {
            HttpSender.removeListener(recording);
        }
    }

    @Test
    void shouldNotStoreWhatTheListenersWereNotToldOf() throws Exception {
        FakeImpl fake = useFake();
        fake.explicitLifetime = true;
        String url = url();
        HttpSender crawler = new HttpSender(HttpSender.CLIENT_SPIDER_INITIATOR);
        HttpRequestConfig quiet = HttpRequestConfig.builder().setNotifyListeners(false).build();
        for (int i = 0; i < 3; i++) {
            crawler.sendAndReceive(navigation(url), quiet);
        }
        assertThat(fake.sent.get(), is(3));
    }

    @Test
    void shouldNotStoreTheFinalResponseOfAFollowedRedirect() throws Exception {
        // Given
        FakeImpl fake = useFake();
        fake.redirect = true;
        fake.explicitLifetime = true;
        String url = url();
        HttpSender crawler = new HttpSender(HttpSender.CLIENT_SPIDER_INITIATOR);
        crawler.setFollowRedirect(true);
        // When
        for (int i = 0; i < 3; i++) {
            crawler.sendAndReceive(navigation(url));
        }
        crawler.sendAndReceive(navigation(url), true);
        // Then
        assertThat(fake.sent.get(), is(4));
    }

    @Test
    void shouldForgetAHostWhoseRedirectSetACookie() throws Exception {
        // Given
        FakeImpl fake = useFake();
        fake.explicitLifetime = true;
        String url = url();
        HttpSender crawler = new HttpSender(HttpSender.CLIENT_SPIDER_INITIATOR);
        crawler.sendAndReceive(navigation(url));
        crawler.sendAndReceive(navigation(url));
        fake.redirect = true;
        fake.redirectCookie = true;
        // When
        crawler.sendAndReceive(navigation(url + "/login"), true);
        fake.redirect = false;
        crawler.sendAndReceive(navigation(url));
        // Then
        assertThat(fake.sent.get(), is(3));
    }

    @Test
    void shouldNotifyTheListenersTheCurrentImplementationHas() throws Exception {
        // Given
        List<String> events = new ArrayList<>();
        HttpSenderListener carried = recorder("carried", 0, events);
        HttpSenderListener stranded = recorder("stranded", 0, events);
        HttpSenderListener removed = recorder("removed", 0, events);
        FakeImpl first = useFake();
        try {
            HttpSender.addListener(carried);
            HttpSender.addListener(removed);
            HttpSender.removeListener(removed);
            // The state of an implementation carries its listeners to the next one.
            FakeImpl second = useFake();
            assertThat(second.listeners, hasItem(carried));
            // Listeners added to the built-in implementation stay with it.
            HttpSender.setImpl(null);
            HttpSender.addListener(stranded);
            FakeImpl third = new FakeImpl();
            HttpSender.setImpl(third);
            assertThat(third.listeners, hasItem(carried));
            assertThat(third.listeners, not(hasItem(stranded)));
            // Only one recorder each, however the state carries it.
            for (FakeImpl impl : List.of(first, second, third)) {
                assertThat(
                        impl.listeners.stream()
                                .filter(l -> l.getListenerOrder() == Integer.MIN_VALUE)
                                .count(),
                        is(1L));
            }
            String url = url();
            HttpSender crawler = new HttpSender(HttpSender.CLIENT_SPIDER_INITIATOR);
            third.explicitLifetime = true;
            crawler.sendAndReceive(navigation(url));
            events.clear();
            // When
            crawler.sendAndReceive(navigation(url));
            // Then
            assertThat(third.sent.get(), is(1));
            assertThat(
                    events,
                    contains("carried request 18", "carried response page target=false age=0"));
        } finally {
            HttpSender.removeListener(carried);
            HttpSender.setImpl(null);
            HttpSender.removeListener(stranded);
        }
    }

    @Test
    void shouldSendACrawlRequestForAUser() throws Exception {
        // Given
        FakeImpl fake = useFake();
        fake.explicitLifetime = true;
        fake.user = mock(User.class);
        String url = url();
        HttpSender crawler = new HttpSender(HttpSender.CLIENT_SPIDER_INITIATOR);
        // When
        for (int i = 0; i < 3; i++) {
            crawler.sendAndReceive(navigation(url));
        }
        // Then
        assertThat(fake.sent.get(), is(3));
    }

    /** Makes every request a user's while it is sent, as Forced User mode does. */
    private static HttpSenderListener forcedUser(User user) {
        return new HttpSenderListener() {
            @Override
            public int getListenerOrder() {
                return 9998;
            }

            @Override
            public void onHttpRequestSend(HttpMessage msg, int initiator, HttpSender sender) {
                msg.setRequestingUser(user);
            }

            @Override
            public void onHttpResponseReceive(HttpMessage msg, int initiator, HttpSender sender) {}
        };
    }

    @Test
    void shouldNotAnswerARequestAListenerMadeAUsersWithAPageFetchedWithoutOne() throws Exception {
        // Given: a page fetched without a user, which a repeat would be answered with.
        FakeImpl fake = useFake();
        fake.explicitLifetime = true;
        String url = url();
        HttpSender crawler = new HttpSender(HttpSender.CLIENT_SPIDER_INITIATOR);
        crawler.sendAndReceive(navigation(url));
        HttpMessage repeat = navigation(url);
        crawler.sendAndReceive(repeat);
        assertThat(fake.sent.get(), is(1));
        assertThat(repeat.isResponseFromTargetHost(), is(false));
        HttpSenderListener forced = forcedUser(mock(User.class));
        try {
            // When: Forced User mode is switched on and the page is asked for again.
            HttpSender.addListener(forced);
            fake.body = "the user's page";
            HttpMessage asUser = navigation(url);
            crawler.sendAndReceive(asUser);
            // Then: the site is asked, as the user.
            assertThat(fake.sent.get(), is(2));
            assertThat(asUser.getResponseBody().toString(), is("the user's page"));
            assertThat(asUser.isResponseFromTargetHost(), is(true));
        } finally {
            HttpSender.removeListener(forced);
        }
    }

    @Test
    void shouldNotKeepAUsersPageForRequestsWithoutAUser() throws Exception {
        // Given: Forced User mode is on while the page is first fetched.
        FakeImpl fake = useFake();
        fake.explicitLifetime = true;
        fake.body = "the user's page";
        String url = url();
        HttpSender crawler = new HttpSender(HttpSender.CLIENT_SPIDER_INITIATOR);
        HttpSenderListener forced = forcedUser(mock(User.class));
        try {
            HttpSender.addListener(forced);
            crawler.sendAndReceive(navigation(url));
            crawler.sendAndReceive(navigation(url));
        } finally {
            HttpSender.removeListener(forced);
        }
        assertThat(fake.sent.get(), is(2));
        // When: the mode is off and the page is asked for without a user.
        fake.body = "page";
        HttpMessage anonymous = navigation(url);
        crawler.sendAndReceive(anonymous);
        // Then: the site is asked; the user's page was not kept.
        assertThat(fake.sent.get(), is(3));
        assertThat(anonymous.getResponseBody().toString(), is("page"));
    }

    @Test
    void shouldSendACrawlRequestThatUsesTheGlobalHttpState() throws Exception {
        // Given
        FakeImpl fake = useFake();
        fake.explicitLifetime = true;
        fake.globalState = true;
        String url = url();
        HttpSender crawler = new HttpSender(HttpSender.CLIENT_SPIDER_INITIATOR);
        // When
        for (int i = 0; i < 3; i++) {
            crawler.sendAndReceive(navigation(url));
        }
        // Then
        assertThat(fake.sent.get(), is(3));
    }

    @Test
    void shouldWatchOnlyTheSpiderWithoutAUserForPagesLeftBehindASignIn() throws Exception {
        // Given
        FakeImpl fake = useFake();
        String base = url();
        fake.responder =
                message -> {
                    String path = message.getRequestHeader().getURI().toString();
                    if (path.endsWith("/account")) {
                        FakeImpl.respond(message, 302, "", "Location: /login?next=/account");
                    } else if (HttpRequestHeader.POST.equals(
                            message.getRequestHeader().getMethod())) {
                        FakeImpl.respond(
                                message, 303, "", "Location: /account", "Set-Cookie: session=2");
                    } else {
                        FakeImpl.respond(message, 200, "page");
                    }
                };
        StatsListener stats = mock(StatsListener.class);
        Stats.addListener(stats);
        try {
            // When
            crawlAndSignIn(new HttpSender(HttpSender.CLIENT_SPIDER_INITIATOR), base + "/client");
            fake.user = mock(User.class);
            crawlAndSignIn(new HttpSender(HttpSender.SPIDER_INITIATOR), base + "/user");
            verify(stats, never()).counterInc(eq(SpiderSignInWatch.STATS_UNREVISITED), anyLong());
            fake.user = null;
            crawlAndSignIn(new HttpSender(HttpSender.SPIDER_INITIATOR), base + "/spider");
            // Then
            verify(stats).counterInc(SpiderSignInWatch.STATS_SIGN_INS);
            verify(stats).counterInc(SpiderSignInWatch.STATS_UNREVISITED, 1);
        } finally {
            Stats.removeListener(stats);
        }
    }

    private static void crawlAndSignIn(HttpSender sender, String base) throws IOException {
        sender.sendAndReceive(new HttpMessage(new URI(base + "/account", true)));
        HttpMessage signIn =
                new HttpMessage(
                        new HttpRequestHeader(
                                "POST "
                                        + base
                                        + "/login HTTP/1.1\r\nContent-Type:"
                                        + " application/x-www-form-urlencoded\r\n\r\n"));
        signIn.setRequestBody("username=ZAP&password=ZAP");
        sender.sendAndReceive(signIn);
    }

    @Test
    void shouldApplyTheCookiesAnAnswerDeletedWhenTheSendEnds() throws Exception {
        // Given: the user's session state, and an answer that deletes one of its cookies, written
        // back as the network add-on does (copy before sending, clear and add back after).
        FakeImpl fake = useFake();
        SessionHttpState state = new SessionHttpState();
        state.addCookie(new Cookie("example.org", "SESSION", "s1", "/", null, false));
        state.addCookie(new Cookie("example.org", "flash", "saved", "/", null, false));
        fake.responder =
                message -> {
                    List<Cookie> copy = new ArrayList<>(List.of(state.getCookies()));
                    copy.removeIf(c -> c.getName().equals("flash"));
                    state.clearCookies();
                    copy.forEach(state::addCookie);
                    FakeImpl.respond(message, 200, "page", "Set-Cookie: flash=; Max-Age=0");
                };
        HttpSender scanner = new HttpSender(HttpSender.ACTIVE_SCANNER_INITIATOR);
        HttpMessage message = new HttpMessage(new URI(url(), true));
        // When: an active scan task's thread sends once, then ends.
        Thread task =
                new Thread(
                        () -> {
                            try {
                                scanner.sendAndReceive(message);
                            } catch (IOException e) {
                                throw new RuntimeException(e);
                            }
                        });
        task.start();
        task.join();
        // Then
        List<String> names = new ArrayList<>();
        for (Cookie c : state.getCookies()) {
            names.add(c.getName());
        }
        assertThat(names, contains("SESSION"));
    }

    @Test
    void shouldHaveNoBrowserRequestGuardByDefault() {
        useFake();
        assertThat(
                new HttpSender(HttpSender.ACTIVE_SCANNER_INITIATOR).getBrowserRequestGuard(),
                is((Object) null));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 2, 3, 4})
    void shouldSendNothingForABrowserRequestTheGuardRefuses(int variant) throws Exception {
        // Given
        FakeImpl fake = useFake();
        HttpSenderListener listener = mock(HttpSenderListener.class);
        HttpSender.addListener(listener);
        try {
            HttpSender scanner = guardedScanner();
            HttpMessage fromBrowser = fromBrowser("http://guard.example/sign-out");
            Path file = Path.of(System.getProperty("java.io.tmpdir"), "guard-" + UUID.randomUUID());
            // When
            IOException refusal =
                    assertThrows(
                            IOException.class,
                            () -> {
                                switch (variant) {
                                    case 0:
                                        scanner.sendAndReceive(fromBrowser);
                                        break;
                                    case 1:
                                        scanner.sendAndReceive(fromBrowser, true);
                                        break;
                                    case 2:
                                        scanner.sendAndReceive(
                                                fromBrowser, HttpRequestConfig.builder().build());
                                        break;
                                    case 3:
                                        scanner.sendAndReceive(fromBrowser, file);
                                        break;
                                    default:
                                        scanner.sendAndReceive(
                                                fromBrowser,
                                                HttpRequestConfig.builder().build(),
                                                file);
                                }
                            });
            // Then
            assertThat(refusal, is(instanceOf(BrowserRequestGuard.RefusedRequestException.class)));
            assertThat(fake.sent.get(), is(0));
            verify(listener, never()).onHttpRequestSend(any(), anyInt(), any());
            verify(listener, never()).onHttpResponseReceive(any(), anyInt(), any());
            assertThat(fromBrowser.getResponseHeader().isEmpty(), is(true));
            assertThat(scanner.getBrowserRequestGuard().getRefused(), is(1L));
        } finally {
            HttpSender.removeListener(listener);
        }
    }

    @Test
    void shouldSendBrowserRequestsTheGuardAllows() throws Exception {
        // Given
        FakeImpl fake = useFake();
        HttpSender scanner = guardedScanner();
        HttpMessage fromBrowser = fromBrowser("http://guard.example/records");
        // When
        scanner.sendAndReceive(fromBrowser);
        // Then
        assertThat(fake.sent.get(), is(1));
        assertThat(fromBrowser.getResponseHeader().getStatusCode(), is(200));
    }

    @Test
    void shouldSendTheScanRulesOwnRequestsToExcludedUrls() throws Exception {
        // Given
        FakeImpl fake = useFake();
        HttpSender scanner = guardedScanner();
        HttpMessage built = new HttpMessage(new URI("http://guard.example/sign-out", true));
        // When
        scanner.sendAndReceive(built);
        // Then
        assertThat(fake.sent.get(), is(1));
    }

    @Test
    void shouldSendBrowserRequestsToExcludedUrlsWithoutAGuard() throws Exception {
        // Given
        FakeImpl fake = useFake();
        HttpSender scanner = guardedScanner();
        scanner.setBrowserRequestGuard(null);
        // When
        scanner.sendAndReceive(fromBrowser("http://guard.example/sign-out"));
        // Then
        assertThat(fake.sent.get(), is(1));
    }

    @Test
    void shouldGuardOnlyTheSenderItWasSetOn() throws Exception {
        // Given
        FakeImpl fake = useFake();
        guardedScanner();
        HttpSender other = new HttpSender(HttpSender.ACTIVE_SCANNER_INITIATOR);
        // When
        other.sendAndReceive(fromBrowser("http://guard.example/sign-out"));
        // Then
        assertThat(fake.sent.get(), is(1));
    }

    private static HttpSender guardedScanner() {
        HttpSender scanner = new HttpSender(HttpSender.ACTIVE_SCANNER_INITIATOR);
        scanner.setBrowserRequestGuard(
                BrowserRequestGuard.create(null, url -> url.endsWith("/sign-out")));
        return scanner;
    }

    private static HttpMessage fromBrowser(String url) throws IOException {
        HttpMessage message = new HttpMessage(new URI(url, true));
        message.getRequestHeader().setLocalAddress(new InetSocketAddress("127.0.0.1", 41234));
        return message;
    }

    @AfterEach
    void cleanUp() {
        org.parosproxy.paros.Constant.messages = messages;
        HttpSender.setImpl(null);
        CrawlResponseReuse.getInstance().clear();
        SpiderSignInWatch.getInstance().clear();
    }

    private static String url() {
        return "http://reuse.example/" + UUID.randomUUID();
    }

    /** A browser navigation, which unlike a request built by ZAP does not ask to revalidate. */
    private static HttpMessage navigation(String url) throws IOException {
        HttpMessage navigation = new HttpMessage(new URI(url, true));
        navigation.getRequestHeader().setHeader("Pragma", null);
        navigation.getRequestHeader().setHeader("Cache-Control", null);
        return navigation;
    }

    private static FakeImpl useFake() {
        FakeImpl fake = new FakeImpl();
        HttpSender.setImpl(fake);
        return fake;
    }

    private static HttpSenderListener listener(
            int order, Consumer<HttpMessage> onRequest, Consumer<HttpMessage> onResponse) {
        return new HttpSenderListener() {
            @Override
            public int getListenerOrder() {
                return order;
            }

            @Override
            public void onHttpRequestSend(HttpMessage msg, int initiator, HttpSender sender) {
                onRequest.accept(msg);
            }

            @Override
            public void onHttpResponseReceive(HttpMessage msg, int initiator, HttpSender sender) {
                onResponse.accept(msg);
            }
        };
    }

    private static HttpSenderListener recorder(String name, int order, List<String> events) {
        return new HttpSenderListener() {
            @Override
            public int getListenerOrder() {
                return order;
            }

            @Override
            public void onHttpRequestSend(HttpMessage msg, int initiator, HttpSender sender) {
                events.add(name + " request " + initiator);
            }

            @Override
            public void onHttpResponseReceive(HttpMessage msg, int initiator, HttpSender sender) {
                events.add(
                        name
                                + " response "
                                + msg.getResponseBody()
                                + " target="
                                + msg.isResponseFromTargetHost()
                                + " age="
                                + msg.getResponseHeader().getHeader("Age"));
            }
        };
    }

    private static void fail() {
        throw new IllegalStateException("A listener failed.");
    }

    /**
     * Sends as the network add-on does: tells the listeners in order of each exchange, not of what
     * they send while told, and tells them of the message again after following redirects.
     */
    private static class FakeImpl implements HttpSenderImpl<HttpSenderContext> {

        private static final ThreadLocal<Boolean> IN_LISTENER = new ThreadLocal<>();

        private final List<HttpSenderListener> listeners = new CopyOnWriteArrayList<>();
        private final AtomicInteger sent = new AtomicInteger();
        private final List<HttpRequestConfig> configs = new CopyOnWriteArrayList<>();
        private boolean globalState;
        private User user;
        private boolean redirect;
        private boolean redirectCookie;
        private boolean explicitLifetime;
        private IOException failure;

        /** What the target sends for a page. */
        private volatile String body = "page";

        /** Answers instead of the page, if set. */
        private volatile Consumer<HttpMessage> responder;

        @Override
        public boolean isGlobalStateEnabled() {
            return globalState;
        }

        @Override
        public void addListener(HttpSenderListener listener) {
            listeners.add(listener);
            List<HttpSenderListener> sorted = new ArrayList<>(listeners);
            sorted.sort(Comparator.comparingInt(HttpSenderListener::getListenerOrder));
            listeners.clear();
            listeners.addAll(sorted);
        }

        @Override
        public void removeListener(HttpSenderListener listener) {
            listeners.remove(listener);
        }

        @Override
        public Object saveState() {
            return new ArrayList<>(listeners);
        }

        @Override
        @SuppressWarnings("unchecked")
        public void restoreState(Object implState) {
            if (implState != null) {
                listeners.addAll((List<HttpSenderListener>) implState);
            }
        }

        @Override
        public HttpSenderContext createContext(HttpSender parent, int initiator) {
            return new FakeContext(parent, initiator, this);
        }

        @Override
        public void sendAndReceive(
                HttpSenderContext ctx, HttpRequestConfig config, HttpMessage msg, Path file)
                throws IOException {
            FakeContext context = (FakeContext) ctx;
            HttpRequestConfig effective =
                    config != null
                            ? config
                            : HttpRequestConfig.builder()
                                    .setFollowRedirects(context.isFollowRedirects())
                                    .build();
            configs.add(effective);
            sent.incrementAndGet();
            boolean notify = effective.isNotifyListeners();
            if (notify) {
                notify(context, l -> l.onHttpRequestSend(msg, context.initiator, context.parent));
            }
            try {
                if (failure != null) {
                    if (notify) {
                        notify(
                                context,
                                l ->
                                        l.onHttpSendFailed(
                                                msg, context.initiator, context.parent, failure));
                    }
                    throw failure;
                }
                if (redirect && effective.isFollowRedirects()) {
                    respond(msg, 302, "", "Location: /landing");
                    if (redirectCookie) {
                        msg.getResponseHeader().addHeader("Set-Cookie", "session=1");
                    }
                    if (notify) {
                        notify(
                                context,
                                l ->
                                        l.onHttpResponseReceive(
                                                msg, context.initiator, context.parent));
                    }
                    HttpMessage landing = msg.cloneAll();
                    respond(
                            landing,
                            200,
                            "landing",
                            explicitLifetime ? "Cache-Control: max-age=60" : "X-Fake: 1");
                    if (notify) {
                        notify(
                                context,
                                l ->
                                        l.onHttpResponseReceive(
                                                landing, context.initiator, context.parent));
                    }
                    msg.setResponseHeader(landing.getResponseHeader());
                    msg.setResponseBody(landing.getResponseBody());
                } else if (responder != null) {
                    responder.accept(msg);
                } else {
                    respond(
                            msg,
                            200,
                            body,
                            explicitLifetime ? "Cache-Control: max-age=60" : "X-Fake: 1");
                }
            } finally {
                if (notify) {
                    notify(
                            context,
                            l -> l.onHttpResponseReceive(msg, context.initiator, context.parent));
                }
            }
        }

        private void notify(FakeContext context, Consumer<HttpSenderListener> notification) {
            if (IN_LISTENER.get() != null) {
                return;
            }
            IN_LISTENER.set(true);
            try {
                for (HttpSenderListener listener : listeners) {
                    try {
                        notification.accept(listener);
                    } catch (Exception e) {
                        // Logged by the add-on.
                    }
                }
            } finally {
                IN_LISTENER.remove();
            }
        }

        private static void respond(HttpMessage msg, int status, String body, String... fields) {
            StringBuilder header =
                    new StringBuilder("HTTP/1.1 ")
                            .append(status)
                            .append(" Reason\r\nContent-Length: ")
                            .append(body.length())
                            .append("\r\n");
            for (String field : fields) {
                header.append(field).append("\r\n");
            }
            try {
                msg.setResponseHeader(header.append("\r\n").toString());
            } catch (HttpMalformedHeaderException e) {
                throw new AssertionError(e);
            }
            msg.setResponseBody(body);
            msg.setResponseFromTargetHost(true);
        }
    }

    private static class FakeContext implements HttpSenderContext {
        private final HttpSender parent;
        private final int initiator;
        private final FakeImpl impl;
        private boolean followRedirects;

        FakeContext(HttpSender parent, int initiator, FakeImpl impl) {
            this.parent = parent;
            this.initiator = initiator;
            this.impl = impl;
        }

        @Override
        public void setUseGlobalState(boolean use) {}

        @Override
        public void setUseCookies(boolean use) {}

        @Override
        public void setFollowRedirects(boolean followRedirects) {
            this.followRedirects = followRedirects;
        }

        @Override
        public boolean isFollowRedirects() {
            return followRedirects;
        }

        @Override
        public void setMaxRedirects(int max) {}

        @Override
        public void setMaxRetriesOnIoError(int max) {}

        @Override
        public void setRemoveUserDefinedAuthHeaders(boolean remove) {}

        @Override
        public void setUser(User user) {}

        @Override
        public User getUser(HttpMessage msg) {
            // As the implementations: the sender's user, else the one the message asks for.
            return impl.user != null || msg == null ? impl.user : msg.getRequestingUser();
        }
    }
}
