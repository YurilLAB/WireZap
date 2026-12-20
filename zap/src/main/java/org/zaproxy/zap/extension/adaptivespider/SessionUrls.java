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

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.model.SiteMap;
import org.parosproxy.paros.model.SiteNode;

/**
 * The URLs the other spiders and the user's own browsing put in the Sites tree, for an Adaptive
 * Spider crawl that starts from the session.
 *
 * <p>The Sites tree holds one node per route (path and parameter names), so this is one URL per
 * route the session knows, not every request ever sent. Only GET requests are taken: a form another
 * spider submitted is not sent again from here (the crawl reads forms from the pages it fetches).
 * The crawl decides what to do with each URL: scope, risk classification and its own dedup apply,
 * as to a link on a page.
 */
final class SessionUrls {

    /**
     * Whose requests count: the user's browsing through the proxy and their own requests, the
     * Traditional Spider (and earlier Adaptive Spider crawls, which share its history type), the
     * AJAX Spider and the Client Spider.
     */
    static final Set<Integer> TYPES =
            Set.of(
                    HistoryReference.TYPE_PROXIED,
                    HistoryReference.TYPE_ZAP_USER,
                    HistoryReference.TYPE_SPIDER,
                    HistoryReference.TYPE_SPIDER_AJAX,
                    HistoryReference.TYPE_CLIENT_SPIDER);

    private SessionUrls() {}

    /**
     * The GET URLs of the tree's nodes, in tree order (depth first, children in their order), each
     * once, without fragments.
     *
     * @param map the Sites tree, walked holding its lock (the lock {@code SiteMap} adds paths
     *     with).
     */
    static List<String> of(SiteMap map) {
        if (map == null) {
            return List.of();
        }
        synchronized (map) {
            return of(map.getRoot());
        }
    }

    /** As {@link #of(SiteMap)}, from the given node. */
    static List<String> of(SiteNode root) {
        Set<String> urls = new LinkedHashSet<>();
        if (root == null) {
            return List.of();
        }
        Deque<SiteNode> stack = new ArrayDeque<>();
        stack.push(root);
        while (!stack.isEmpty()) {
            SiteNode node = stack.pop();
            String url = url(node.getHistoryReference());
            if (url != null) {
                urls.add(url);
            }
            for (int i = node.getChildCount() - 1; i >= 0; i--) {
                stack.push((SiteNode) node.getChildAt(i));
            }
        }
        return new ArrayList<>(urls);
    }

    private static String url(HistoryReference ref) {
        if (ref == null
                || !TYPES.contains(ref.getHistoryType())
                || !"GET".equalsIgnoreCase(ref.getMethod())
                || ref.getURI() == null) {
            return null;
        }
        // The URI's toString() leaves the fragment out (getEscapedURIReference() would keep it).
        return ref.getURI().toString();
    }
}
