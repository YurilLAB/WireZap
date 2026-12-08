/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2022 The ZAP Development Team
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
import static org.hamcrest.Matchers.is;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.BDDMockito.given;
import static org.mockito.BDDMockito.willAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import java.io.IOException;
import java.nio.file.Path;
import java.util.UUID;
import org.apache.commons.httpclient.URI;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.zaproxy.zap.network.CrawlResponseReuse;
import org.zaproxy.zap.network.HttpSenderContext;
import org.zaproxy.zap.network.HttpSenderImpl;
import org.zaproxy.zap.users.User;

/** Unit test for {@link HttpSender}. */
class HttpSenderUnitTest {

    private HttpMessage msg;
    private HttpSenderImpl<HttpSenderContext> impl;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setup() {
        impl = mock(HttpSenderImpl.class);
        HttpSender.setImpl(impl);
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
        HttpSenderContext createdCtx = mock(HttpSenderContext.class);
        given(impl.createContext(any(), anyInt())).willReturn(createdCtx);
        willAnswer(
                        invocation -> {
                            HttpMessage sent = invocation.getArgument(2);
                            sent.setResponseHeader("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n");
                            sent.setResponseBody("page");
                            sent.setResponseFromTargetHost(true);
                            return null;
                        })
                .given(impl)
                .sendAndReceive(eq(createdCtx), any(), any(), any());
        String url = "http://reuse.example/" + UUID.randomUUID();
        HttpSender spider = new HttpSender(HttpSender.SPIDER_INITIATOR);
        HttpSender crawler = new HttpSender(HttpSender.CLIENT_SPIDER_INITIATOR);
        HttpMessage spiderRepeat = new HttpMessage(new URI(url, true));
        HttpMessage[] navigations = new HttpMessage[3];
        for (int i = 0; i < navigations.length; i++) {
            // A browser navigation, unlike a request built by ZAP, does not ask to revalidate.
            navigations[i] = new HttpMessage(new URI(url, true));
            navigations[i].getRequestHeader().setHeader("Pragma", null);
            navigations[i].getRequestHeader().setHeader("Cache-Control", null);
        }
        try {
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
            verify(impl, times(4)).sendAndReceive(eq(createdCtx), any(), any(), any());
            assertThat(spiderRepeat.getResponseBody().toString(), is("page"));
            assertThat(spiderRepeat.isResponseFromTargetHost(), is(false));
            assertThat(navigations[0].isResponseFromTargetHost(), is(true));
            assertThat(navigations[1].getResponseBody().toString(), is("page"));
            assertThat(navigations[1].isResponseFromTargetHost(), is(false));
        } finally {
            CrawlResponseReuse.getInstance().clear();
        }
    }

    @Test
    void shouldSendACrawlRequestForAUser() throws Exception {
        // Given
        HttpSenderContext createdCtx = mock(HttpSenderContext.class);
        given(impl.createContext(any(), anyInt())).willReturn(createdCtx);
        given(createdCtx.getUser(any())).willReturn(mock(User.class));
        willAnswer(
                        invocation -> {
                            HttpMessage sent = invocation.getArgument(2);
                            sent.setResponseHeader("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n");
                            sent.setResponseBody("page");
                            sent.setResponseFromTargetHost(true);
                            return null;
                        })
                .given(impl)
                .sendAndReceive(eq(createdCtx), any(), any(), any());
        String url = "http://reuse.example/" + UUID.randomUUID();
        HttpSender crawler = new HttpSender(HttpSender.CLIENT_SPIDER_INITIATOR);
        try {
            // When
            for (int i = 0; i < 2; i++) {
                HttpMessage navigation = new HttpMessage(new URI(url, true));
                navigation.getRequestHeader().setHeader("Pragma", null);
                navigation.getRequestHeader().setHeader("Cache-Control", null);
                crawler.sendAndReceive(navigation);
            }
            // Then
            verify(impl, times(2)).sendAndReceive(eq(createdCtx), any(), any(), any());
        } finally {
            CrawlResponseReuse.getInstance().clear();
        }
    }

    @Test
    void shouldSendACrawlRequestThatUsesTheGlobalHttpState() throws Exception {
        // Given
        HttpSenderContext createdCtx = mock(HttpSenderContext.class);
        given(impl.createContext(any(), anyInt())).willReturn(createdCtx);
        given(impl.isGlobalStateEnabled()).willReturn(true);
        willAnswer(
                        invocation -> {
                            HttpMessage sent = invocation.getArgument(2);
                            sent.setResponseHeader("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n");
                            sent.setResponseBody("page");
                            sent.setResponseFromTargetHost(true);
                            return null;
                        })
                .given(impl)
                .sendAndReceive(eq(createdCtx), any(), any(), any());
        String url = "http://reuse.example/" + UUID.randomUUID();
        HttpSender crawler = new HttpSender(HttpSender.CLIENT_SPIDER_INITIATOR);
        try {
            // When
            for (int i = 0; i < 2; i++) {
                HttpMessage navigation = new HttpMessage(new URI(url, true));
                navigation.getRequestHeader().setHeader("Pragma", null);
                navigation.getRequestHeader().setHeader("Cache-Control", null);
                crawler.sendAndReceive(navigation);
            }
            // Then
            verify(impl, times(2)).sendAndReceive(eq(createdCtx), any(), any(), any());
        } finally {
            CrawlResponseReuse.getInstance().clear();
        }
    }
}
