/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The ZAP Development Team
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

import java.net.HttpCookie;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicInteger;
import org.apache.commons.httpclient.Cookie;
import org.apache.commons.httpclient.HttpState;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.authentication.AuthenticationMethod.AuthCheckingStrategy;
import org.zaproxy.zap.authentication.VerificationMethod;
import org.zaproxy.zap.extension.adaptivespider.crawl.Identity;
import org.zaproxy.zap.users.User;

/** A ZAP context user as a crawl identity. */
final class ZapUserIdentity implements Identity {

    private static final Logger LOGGER = LogManager.getLogger(ZapUserIdentity.class);

    private final User user;
    private final AtomicInteger signIns = new AtomicInteger();

    ZapUserIdentity(User user) {
        this.user = user;
    }

    @Override
    public String getName() {
        return user.getName();
    }

    @Override
    public User getZapUser() {
        return user;
    }

    /**
     * Applies the user's authenticated session to the request (signing in first if needed): its
     * session tokens, and the cookies of its session that match the request. The message gets no
     * requesting user, so the sender does not sign in again and resend on its own.
     */
    @Override
    public void prepare(HttpMessage msg) {
        if (user.requiresAuthentication()) {
            // ZAP signs the user in inside processMessageToMatchUser: count it and say so.
            signIns.incrementAndGet();
            LOGGER.info(
                    "Adaptive Spider: ZAP signs in {} before a request to {}",
                    user.getName(),
                    msg.getRequestHeader().getURI());
        }
        user.processMessageToMatchUser(msg);
        HttpState state = user.getCorrespondingHttpState();
        if (state == null) {
            return;
        }
        String host = msg.getRequestHeader().getHostName().toLowerCase(Locale.ROOT);
        String path;
        try {
            path = msg.getRequestHeader().getURI().getPath();
        } catch (Exception e) {
            path = "/";
        }
        if (path == null || path.isEmpty()) {
            path = "/";
        }
        List<HttpCookie> cookies = msg.getRequestHeader().getHttpCookies();
        List<String> names = new ArrayList<>();
        for (HttpCookie c : cookies) {
            names.add(c.getName());
        }
        state.purgeExpiredCookies();
        for (Cookie c : state.getCookies()) {
            if (names.contains(c.getName()) || !domainMatches(host, c.getDomain())) {
                continue;
            }
            String cp = c.getPath() == null || c.getPath().isEmpty() ? "/" : c.getPath();
            if (!path.startsWith(cp)) {
                continue;
            }
            cookies.add(new HttpCookie(c.getName(), c.getValue()));
            names.add(c.getName());
        }
        msg.setCookies(cookies);
    }

    static boolean domainMatches(String host, String domain) {
        if (domain == null || domain.isEmpty()) {
            return true;
        }
        String d = domain.toLowerCase(Locale.ROOT);
        if (d.startsWith(".")) {
            d = d.substring(1);
        }
        return host.equals(d) || host.endsWith("." + d);
    }

    /** Cookies the response sets go into the user's session, as ZAP's sender would do. */
    @Override
    public void received(HttpMessage msg) {
        HttpState state = user.getCorrespondingHttpState();
        if (state == null || msg.getResponseHeader().isEmpty()) {
            return;
        }
        String host = msg.getRequestHeader().getHostName();
        long now = System.currentTimeMillis();
        for (HttpCookie c : msg.getResponseHeader().getHttpCookies(host)) {
            Date expiry = c.getMaxAge() >= 0 ? new Date(now + c.getMaxAge() * 1000L) : null;
            state.addCookie(
                    new Cookie(
                            c.getDomain() == null ? host : c.getDomain(),
                            c.getName(),
                            c.getValue(),
                            c.getPath() == null ? "/" : c.getPath(),
                            expiry,
                            c.getSecure()));
        }
    }

    @Override
    public boolean managesCookies() {
        return true;
    }

    @Override
    public boolean needsSignIn() {
        return user.requiresAuthentication();
    }

    @Override
    public int getSignIns() {
        return signIns.get();
    }

    /**
     * ZAP's verification, only when it is indicator based (checking a response costs nothing);
     * poll-URL verification would send requests, so it is left to the sender.
     */
    @Override
    public Verdict verify(HttpMessage msg) {
        if (user.getContext() == null) {
            return Verdict.UNKNOWN;
        }
        VerificationMethod v = user.getContext().getVerificationMethod();
        if (v == null
                || (v.getLoggedInIndicatorPattern() == null
                        && v.getLoggedOutIndicatorPattern() == null)) {
            return Verdict.UNKNOWN;
        }
        AuthCheckingStrategy s = v.getAuthCheckingStrategy();
        if (s != AuthCheckingStrategy.EACH_RESP && s != AuthCheckingStrategy.EACH_REQ_RESP) {
            return Verdict.UNKNOWN;
        }
        return user.isAuthenticated(msg) ? Verdict.SIGNED_IN : Verdict.SIGNED_OUT;
    }

    @Override
    public boolean reauthenticate() {
        user.authenticate();
        return !user.requiresAuthentication();
    }
}
