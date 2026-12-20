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
        boolean secure = msg.getRequestHeader().isSecure();
        state.purgeExpiredCookies();
        for (Cookie c : state.getCookies()) {
            if (names.contains(c.getName())) {
                continue;
            }
            // As a browser sends them (RFC 6265, 5.4): a Secure cookie only over HTTPS, a cookie
            // set without a Domain only to the host that set it, and a path by whole segments.
            if (c.getSecure() && !secure) {
                continue;
            }
            if (!domainMatches(host, c.getDomain(), sharedWithSubdomains(c))) {
                continue;
            }
            String cp = c.getPath() == null || c.getPath().isEmpty() ? "/" : c.getPath();
            if (!pathMatches(path, cp)) {
                continue;
            }
            cookies.add(new HttpCookie(c.getName(), c.getValue()));
            names.add(c.getName());
        }
        msg.setCookies(cookies);
    }

    /** A cookie set with a Domain attribute (or a domain written with a leading dot). */
    private static boolean sharedWithSubdomains(Cookie c) {
        return c.isDomainAttributeSpecified()
                || (c.getDomain() != null && c.getDomain().startsWith("."));
    }

    static boolean domainMatches(String host, String domain, boolean subdomains) {
        if (domain == null || domain.isEmpty()) {
            return true;
        }
        String d = domain.toLowerCase(Locale.ROOT);
        if (d.startsWith(".")) {
            d = d.substring(1);
        }
        return host.equals(d) || (subdomains && host.endsWith("." + d));
    }

    /**
     * Whether a host may set a cookie for the domain: the host itself or a domain it is part of,
     * and not a bare top-level name ({@code Domain=com}), which every site under it would get. A
     * browser refuses the others.
     */
    static boolean mayBeSetBy(String host, String domain) {
        String d = domain.toLowerCase(Locale.ROOT);
        if (d.startsWith(".")) {
            d = d.substring(1);
        }
        return domainMatches(host, d, true) && (d.indexOf('.') >= 0 || d.equals(host));
    }

    /** RFC 6265, 5.1.4: the cookie's path is the request's path or a whole-segment prefix of it. */
    static boolean pathMatches(String path, String cookiePath) {
        if (path.equals(cookiePath)) {
            return true;
        }
        return path.startsWith(cookiePath)
                && (cookiePath.endsWith("/") || path.charAt(cookiePath.length()) == '/');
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
        for (HttpCookie c : msg.getResponseHeader().getHttpCookies(null)) {
            boolean domainSet = c.getDomain() != null && !c.getDomain().isEmpty();
            if (domainSet && !mayBeSetBy(host.toLowerCase(Locale.ROOT), c.getDomain())) {
                continue;
            }
            Date expiry = c.getMaxAge() >= 0 ? new Date(now + c.getMaxAge() * 1000L) : null;
            Cookie cookie =
                    new Cookie(
                            domainSet ? c.getDomain() : host,
                            c.getName(),
                            c.getValue(),
                            c.getPath() == null ? "/" : c.getPath(),
                            expiry,
                            c.getSecure());
            // Without a Domain attribute the cookie is for this host only, not its subdomains.
            cookie.setDomainAttributeSpecified(domainSet);
            state.addCookie(cookie);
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
