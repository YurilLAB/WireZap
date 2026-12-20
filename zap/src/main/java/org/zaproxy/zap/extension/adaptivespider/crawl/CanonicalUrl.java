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

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * A URL in canonical form, made only by {@link Canonicalizer}. The request URL keeps the query as
 * written; the dedup key sorts the query and drops session and per-visit token parameters.
 */
public final class CanonicalUrl {

    /** A query parameter, name and value as written (percent-encoding normalised). */
    public record Param(String name, String value) {}

    private final String scheme;
    private final String host;
    private final int port;
    private final String path;
    private final String query;
    private final String routeFragment;
    private final String dedupKey;
    private final List<Param> params;

    CanonicalUrl(
            String scheme,
            String host,
            int port,
            String path,
            String query,
            String routeFragment,
            String dedupKey,
            List<Param> params) {
        this.scheme = scheme;
        this.host = host;
        this.port = port;
        this.path = path;
        this.query = query;
        this.routeFragment = routeFragment;
        this.dedupKey = dedupKey;
        this.params = Collections.unmodifiableList(new ArrayList<>(params));
    }

    public String getScheme() {
        return scheme;
    }

    public String getHost() {
        return host;
    }

    /** The explicit port, or -1 for the scheme's default port. */
    public int getPort() {
        return port;
    }

    public int getEffectivePort() {
        if (port != -1) {
            return port;
        }
        return "https".equals(scheme) ? 443 : 80;
    }

    public String getPath() {
        return path;
    }

    /** The query as written (normalised encoding), or {@code null} if none. */
    public String getQuery() {
        return query;
    }

    /** The fragment if it looks like a client-side route ({@code #/} or {@code #!}), else null. */
    public String getRouteFragment() {
        return routeFragment;
    }

    public List<Param> getParams() {
        return params;
    }

    public String getOrigin() {
        return scheme + "://" + host + (port == -1 ? "" : ":" + port);
    }

    /** The directory of the path, ending with {@code /}. */
    public String getDirectory() {
        int idx = path.lastIndexOf('/');
        return idx < 0 ? "/" : path.substring(0, idx + 1);
    }

    /** The URL to request: no fragment, query as written. */
    public String getRequestUrl() {
        return getOrigin() + path + (query == null ? "" : "?" + query);
    }

    /** The key used to tell whether two URLs are the same resource for the crawl. */
    public String getDedupKey() {
        return dedupKey;
    }

    /** This URL without its route fragment. */
    public CanonicalUrl withoutRoute() {
        if (routeFragment == null) {
            return this;
        }
        int idx = dedupKey.indexOf('#');
        return new CanonicalUrl(
                scheme,
                host,
                port,
                path,
                query,
                null,
                idx < 0 ? dedupKey : dedupKey.substring(0, idx),
                params);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof CanonicalUrl)) {
            return false;
        }
        CanonicalUrl other = (CanonicalUrl) o;
        return getRequestUrl().equals(other.getRequestUrl())
                && Objects.equals(routeFragment, other.routeFragment);
    }

    @Override
    public int hashCode() {
        return Objects.hash(getRequestUrl(), routeFragment);
    }

    @Override
    public String toString() {
        return getRequestUrl() + (routeFragment == null ? "" : "#" + routeFragment);
    }
}
