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
package org.zaproxy.zap.extension.adaptivespider.crawl;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.testutils.TestHttpSender;

/**
 * An in-process web site for crawl tests: routes by host and path, sessions by cookie, and a log of
 * every arrival. Served through {@link TestHttpSender}, so no network is used.
 */
final class FixtureSite implements TestHttpSender.HttpMessageHandler {

    /** A request as the site sees it. */
    static final class Request {
        final String method;
        final String host;
        final String path;
        final String query;
        final Map<String, String> params;
        final String user;
        final String body;

        /** The request headers, names in lower case. */
        final Map<String, String> headers = new LinkedHashMap<>();

        Request(
                String method,
                String host,
                String path,
                String query,
                Map<String, String> params,
                String user,
                String body) {
            this.method = method;
            this.host = host;
            this.path = path;
            this.query = query;
            this.params = params;
            this.user = user;
            this.body = body;
        }

        String param(String name) {
            return params.get(name);
        }

        boolean guest() {
            return user == null;
        }

        @Override
        public String toString() {
            return method + " " + host + path + (query == null ? "" : "?" + query);
        }
    }

    /** A response. */
    static final class Response {
        int status = 200;
        String contentType = "text/html; charset=UTF-8";
        String body = "";

        /** The body as bytes, when it is not text (sent instead of {@link #body}). */
        byte[] raw;

        final Map<String, String> headers = new LinkedHashMap<>();
        boolean timeout;
    }

    private final Map<String, Function<Request, Response>> exact = new LinkedHashMap<>();
    private final Map<String, Function<Request, Response>> prefixes = new LinkedHashMap<>();
    private final Map<String, String> sessions = new HashMap<>();
    private final Map<String, Integer> sessionUses = new HashMap<>();
    private final Map<String, Integer> expireAfter = new HashMap<>();
    private final List<String> arrivals = Collections.synchronizedList(new ArrayList<>());
    private final List<Request> requests = Collections.synchronizedList(new ArrayList<>());
    private final AtomicInteger inFlight = new AtomicInteger();
    private final AtomicInteger maxInFlight = new AtomicInteger();
    private final AtomicInteger tokens = new AtomicInteger();
    private Function<Request, Response> notFound = r -> status(404, "<html>no</html>");
    private long delayMillis;
    private long jitterMillis;

    FixtureSite route(String hostAndPath, Function<Request, Response> handler) {
        exact.put(hostAndPath, handler);
        return this;
    }

    FixtureSite prefix(String hostAndPathPrefix, Function<Request, Response> handler) {
        prefixes.put(hostAndPathPrefix, handler);
        return this;
    }

    FixtureSite notFound(Function<Request, Response> handler) {
        this.notFound = handler;
        return this;
    }

    FixtureSite delay(long millis) {
        this.delayMillis = millis;
        return this;
    }

    /**
     * Holds each request a random 0 to {@code maxMillis} ms before the site counts it (session use,
     * arrival): requests in flight together then arrive in a random order, as over a network.
     */
    FixtureSite jitter(long maxMillis) {
        this.jitterMillis = maxMillis;
        return this;
    }

    /** Starts a session for the user and returns its token. */
    synchronized String login(String user) {
        String token = "s" + tokens.incrementAndGet() + user;
        sessions.put(token, user);
        sessionUses.put(token, 0);
        return token;
    }

    /** Every session of the user ends after this many requests. */
    synchronized void expireSessionsAfter(String user, int requests) {
        expireAfter.put(user, requests);
    }

    synchronized void endSession(String token) {
        sessions.remove(token);
    }

    synchronized void endSessionsOf(String user) {
        sessions.values().removeIf(user::equals);
    }

    List<String> arrivals() {
        synchronized (arrivals) {
            return new ArrayList<>(arrivals);
        }
    }

    List<Request> requests() {
        synchronized (requests) {
            return new ArrayList<>(requests);
        }
    }

    long count(String methodAndUrlPrefix) {
        return arrivals().stream().filter(a -> a.startsWith(methodAndUrlPrefix)).count();
    }

    int maxInFlight() {
        return maxInFlight.get();
    }

    @Override
    public void handle(HttpMessage msg) throws Exception {
        String method = msg.getRequestHeader().getMethod();
        org.apache.commons.httpclient.URI uri = msg.getRequestHeader().getURI();
        String host = uri.getHost() + (uri.getPort() == -1 ? "" : ":" + uri.getPort());
        String path = uri.getEscapedPath() == null ? "/" : uri.getEscapedPath();
        String query = uri.getEscapedQuery();
        String body = msg.getRequestBody().toString();
        Map<String, String> params = new LinkedHashMap<>();
        parse(query, params);
        if ("POST".equals(method)) {
            parse(body, params);
        }
        if (jitterMillis > 0) {
            Thread.sleep(
                    java.util.concurrent.ThreadLocalRandom.current().nextLong(jitterMillis + 1));
        }
        String user = userOf(msg.getRequestHeader().getHeader("Cookie"));
        Request req = new Request(method, host, path, query, params, user, body);
        for (org.parosproxy.paros.network.HttpHeaderField h : msg.getRequestHeader().getHeaders()) {
            req.headers.put(h.getName().toLowerCase(java.util.Locale.ROOT), h.getValue());
        }
        arrivals.add(method + " " + "http://" + host + path + (query == null ? "" : "?" + query));
        requests.add(req);
        int now = inFlight.incrementAndGet();
        maxInFlight.accumulateAndGet(now, Math::max);
        try {
            if (delayMillis > 0) {
                Thread.sleep(delayMillis);
            }
            Response r = dispatch(req);
            if (r.timeout) {
                throw new java.net.SocketTimeoutException("Read timed out");
            }
            byte[] bytes = r.raw != null ? r.raw : r.body.getBytes(StandardCharsets.UTF_8);
            StringBuilder header = new StringBuilder();
            header.append("HTTP/1.1 ").append(r.status).append(' ').append(reason(r.status));
            header.append("\r\nContent-Type: ").append(r.contentType);
            for (Map.Entry<String, String> e : r.headers.entrySet()) {
                header.append("\r\n").append(e.getKey()).append(": ").append(e.getValue());
            }
            header.append("\r\nContent-Length: ").append(bytes.length).append("\r\n\r\n");
            msg.setResponseHeader(header.toString());
            msg.setResponseBody(bytes);
        } finally {
            inFlight.decrementAndGet();
        }
    }

    private Response dispatch(Request req) {
        Function<Request, Response> h = exact.get(req.host + req.path);
        if (h == null) {
            String best = null;
            for (String p : prefixes.keySet()) {
                if ((req.host + req.path).startsWith(p)
                        && (best == null || p.length() > best.length())) {
                    best = p;
                }
            }
            h = best == null ? notFound : prefixes.get(best);
        }
        return h.apply(req);
    }

    private synchronized String userOf(String cookie) {
        if (cookie == null) {
            return null;
        }
        for (String part : cookie.split(";")) {
            String p = part.trim();
            if (p.startsWith("sid=")) {
                String token = p.substring(4);
                String user = sessions.get(token);
                if (user == null) {
                    return null;
                }
                int uses = sessionUses.merge(token, 1, Integer::sum);
                Integer limit = expireAfter.get(user);
                if (limit != null && uses > limit) {
                    sessions.remove(token);
                    return null;
                }
                return user;
            }
        }
        return null;
    }

    private static void parse(String s, Map<String, String> out) {
        if (s == null || s.isEmpty()) {
            return;
        }
        for (String part : s.split("&")) {
            int eq = part.indexOf('=');
            String k = eq < 0 ? part : part.substring(0, eq);
            String v = eq < 0 ? "" : part.substring(eq + 1);
            out.put(
                    URLDecoder.decode(k, StandardCharsets.UTF_8),
                    URLDecoder.decode(v, StandardCharsets.UTF_8));
        }
    }

    private static String reason(int status) {
        switch (status) {
            case 200:
                return "OK";
            case 302:
                return "Found";
            case 303:
                return "See Other";
            case 401:
                return "Unauthorized";
            case 403:
                return "Forbidden";
            case 404:
                return "Not Found";
            case 429:
                return "Too Many Requests";
            case 503:
                return "Service Unavailable";
            default:
                return "Status";
        }
    }

    // ---- response helpers

    static Response html(String body) {
        Response r = new Response();
        r.body = body;
        return r;
    }

    /** A page in the shared layout: nav links, a heading and the given content. */
    static Response page(String title, String content) {
        return html(layout(title, content));
    }

    static String layout(String title, String content) {
        return "<html><head><title>"
                + title
                + "</title></head><body><nav><a href=\"/\">Home</a></nav><main><h1>"
                + title
                + "</h1>"
                + content
                + "</main></body></html>";
    }

    static Response status(int status, String body) {
        Response r = html(body);
        r.status = status;
        return r;
    }

    static Response redirect(int status, String location) {
        Response r = status(status, "");
        r.headers.put("Location", location);
        return r;
    }

    static Response binary(String contentType, byte[] raw) {
        Response r = new Response();
        r.contentType = contentType;
        r.raw = raw;
        return r;
    }

    static Response typed(String contentType, String body) {
        Response r = html(body);
        r.contentType = contentType;
        return r;
    }

    static Response timeout() {
        Response r = new Response();
        r.timeout = true;
        return r;
    }

    static String links(String... hrefs) {
        StringBuilder sb = new StringBuilder("<ul>");
        for (String h : hrefs) {
            sb.append("<li><a href=\"").append(h).append("\">").append(h).append("</a></li>");
        }
        return sb.append("</ul>").toString();
    }
}
