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
package org.zaproxy.zap.extension.adaptivespider;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import org.apache.commons.httpclient.URI;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.users.User;

/** The ZAP user as a crawl identity: the sign-ins ZAP makes inside prepare() are counted. */
class ZapUserIdentityUnitTest {

    @Test
    void aSignInThatPrepareMakesIsCounted() throws Exception {
        User user = mock(User.class);
        given(user.getName()).willReturn("customer");
        given(user.requiresAuthentication()).willReturn(true, false);
        ZapUserIdentity identity = new ZapUserIdentity(user);
        HttpMessage msg = new HttpMessage(new URI("http://site.test/", true));
        identity.prepare(msg);
        identity.prepare(msg);
        assertThat(identity.getSignIns(), is(1));
        verify(user, times(2)).processMessageToMatchUser(msg);
    }

    private static org.apache.commons.httpclient.Cookie cookie(
            String domain, String name, String path, boolean secure, boolean domainAttribute) {
        org.apache.commons.httpclient.Cookie cookie =
                new org.apache.commons.httpclient.Cookie(domain, name, "v", path, null, secure);
        cookie.setDomainAttributeSpecified(domainAttribute);
        return cookie;
    }

    private static String cookiesSentTo(String url, org.apache.commons.httpclient.Cookie... cookies)
            throws Exception {
        User user = mock(User.class);
        org.apache.commons.httpclient.HttpState state =
                new org.apache.commons.httpclient.HttpState();
        state.addCookies(cookies);
        given(user.getCorrespondingHttpState()).willReturn(state);
        HttpMessage msg = new HttpMessage(new URI(url, true));
        new ZapUserIdentity(user).prepare(msg);
        String sent = msg.getRequestHeader().getHeader("Cookie");
        return sent == null ? "" : sent;
    }

    @Test
    void aSecureCookieIsOnlySentOverHttps() throws Exception {
        org.apache.commons.httpclient.Cookie session = cookie("site.test", "sid", "/", true, false);
        org.apache.commons.httpclient.Cookie plain = cookie("site.test", "lang", "/", false, false);
        assertThat(cookiesSentTo("http://site.test/account", session, plain), is("lang=v"));
        assertThat(cookiesSentTo("https://site.test/account", session, plain), is("sid=v; lang=v"));
    }

    @Test
    void aCookieSetWithoutADomainStaysWithItsHost() throws Exception {
        org.apache.commons.httpclient.Cookie hostOnly =
                cookie("site.test", "sid", "/", false, false);
        org.apache.commons.httpclient.Cookie shared = cookie("site.test", "team", "/", false, true);
        org.apache.commons.httpclient.Cookie dotted =
                cookie(".site.test", "old", "/", false, false);
        assertThat(
                cookiesSentTo("http://site.test/", hostOnly, shared, dotted),
                is("sid=v; team=v; old=v"));
        assertThat(
                cookiesSentTo("http://files.site.test/", hostOnly, shared, dotted),
                is("team=v; old=v"));
        assertThat(cookiesSentTo("http://othersite.test/", hostOnly, shared, dotted), is(""));
        assertThat(cookiesSentTo("http://evilsite.test/", hostOnly, shared, dotted), is(""));
    }

    @Test
    void aCookiesPathMatchesByWholeSegments() throws Exception {
        org.apache.commons.httpclient.Cookie app = cookie("site.test", "app", "/app", false, false);
        org.apache.commons.httpclient.Cookie dir =
                cookie("site.test", "dir", "/app/", false, false);
        assertThat(cookiesSentTo("http://site.test/app", app, dir), is("app=v"));
        assertThat(cookiesSentTo("http://site.test/app/", app, dir), is("app=v; dir=v"));
        assertThat(cookiesSentTo("http://site.test/app/x", app, dir), is("app=v; dir=v"));
        assertThat(cookiesSentTo("http://site.test/application", app, dir), is(""));
        assertThat(cookiesSentTo("http://site.test/", app, dir), is(""));
    }

    @Test
    void cookiesAResponseSetsAreKeptAsABrowserKeepsThem() throws Exception {
        User user = mock(User.class);
        org.apache.commons.httpclient.HttpState state =
                new org.apache.commons.httpclient.HttpState();
        given(user.getCorrespondingHttpState()).willReturn(state);
        ZapUserIdentity identity = new ZapUserIdentity(user);
        HttpMessage answer = new HttpMessage(new URI("https://shop.site.test/login", true));
        answer.setResponseHeader(
                "HTTP/1.1 200 OK\r\n"
                        + "Set-Cookie: sid=1; Path=/; Secure\r\n"
                        + "Set-Cookie: team=2; Domain=site.test; Path=/\r\n"
                        + "Set-Cookie: stolen=3; Domain=other.test; Path=/\r\n"
                        + "Set-Cookie: wide=4; Domain=test; Path=/\r\n");
        identity.received(answer);
        // The host's own cookie stays with the host; the shared one reaches the other subdomain.
        HttpMessage same = new HttpMessage(new URI("https://shop.site.test/cart", true));
        identity.prepare(same);
        assertThat(same.getRequestHeader().getHeader("Cookie"), is("sid=1; team=2"));
        HttpMessage below = new HttpMessage(new URI("https://api.shop.site.test/", true));
        identity.prepare(below);
        assertThat(below.getRequestHeader().getHeader("Cookie"), is("team=2"));
        HttpMessage sibling = new HttpMessage(new URI("https://files.site.test/", true));
        identity.prepare(sibling);
        assertThat(sibling.getRequestHeader().getHeader("Cookie"), is("team=2"));
        // Cookies for a domain the host is not part of, or for a bare top-level name, were
        // refused: nothing goes to another site.
        HttpMessage other = new HttpMessage(new URI("https://other.test/", true));
        identity.prepare(other);
        assertThat(
                other.getRequestHeader().getHeader("Cookie"),
                is(org.hamcrest.Matchers.nullValue()));
        // The Secure cookie does not go over plain HTTP.
        HttpMessage plain = new HttpMessage(new URI("http://shop.site.test/cart", true));
        identity.prepare(plain);
        assertThat(plain.getRequestHeader().getHeader("Cookie"), is("team=2"));
    }

    @Test
    void anIdentityThatZapWouldSignInFirstNeedsASignIn() {
        User user = mock(User.class);
        given(user.requiresAuthentication()).willReturn(true);
        assertThat(new ZapUserIdentity(user).needsSignIn(), is(true));
    }
}
