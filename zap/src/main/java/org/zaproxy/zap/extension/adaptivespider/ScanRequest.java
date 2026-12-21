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

import java.util.List;
import org.zaproxy.zap.extension.adaptivespider.crawl.ActionPolicy;
import org.zaproxy.zap.model.Context;
import org.zaproxy.zap.users.User;

/**
 * What the user asked for when starting a scan.
 *
 * @param url the start URL.
 * @param context the context that sets the scope, or {@code null} for the start URL's origin and
 *     path prefix.
 * @param users the context users to crawl as, in order (after the guest).
 * @param guest whether to crawl as the guest first.
 * @param minutes the duration budget (below 1: default).
 * @param requests the request budget (below 1: default).
 * @param depth the maximum depth (negative: default).
 * @param seed the seed, or {@code null} for a random one.
 * @param threadsPerHost requests in flight per host (below 1: default).
 * @param actionPolicy whether and where changes are sent, or {@code null} for the options' default.
 * @param browser whether pages are run in a browser, or {@code null} for the options' default.
 * @param fromSession whether each identity is also offered, after its own crawl, the URLs the other
 *     spiders and the user's browsing put in the Sites tree.
 */
public record ScanRequest(
        String url,
        Context context,
        List<User> users,
        boolean guest,
        int minutes,
        int requests,
        int depth,
        Long seed,
        int threadsPerHost,
        ActionPolicy actionPolicy,
        Boolean browser,
        boolean fromSession) {

    /** The same request at another start URL (to start again where the site sent the crawl). */
    public ScanRequest withUrl(String otherUrl) {
        return new ScanRequest(
                otherUrl,
                context,
                users,
                guest,
                minutes,
                requests,
                depth,
                seed,
                threadsPerHost,
                actionPolicy,
                browser,
                fromSession);
    }

    /** A request that does not start from the session. */
    public ScanRequest(
            String url,
            Context context,
            List<User> users,
            boolean guest,
            int minutes,
            int requests,
            int depth,
            Long seed,
            int threadsPerHost,
            ActionPolicy actionPolicy,
            Boolean browser) {
        this(
                url,
                context,
                users,
                guest,
                minutes,
                requests,
                depth,
                seed,
                threadsPerHost,
                actionPolicy,
                browser,
                false);
    }

    /** A request that leaves the browser source to the options. */
    public ScanRequest(
            String url,
            Context context,
            List<User> users,
            boolean guest,
            int minutes,
            int requests,
            int depth,
            Long seed,
            int threadsPerHost,
            ActionPolicy actionPolicy) {
        this(
                url,
                context,
                users,
                guest,
                minutes,
                requests,
                depth,
                seed,
                threadsPerHost,
                actionPolicy,
                null,
                false);
    }
}
