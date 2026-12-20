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
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.is;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;

import java.util.List;
import org.apache.commons.httpclient.URI;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.model.Session;
import org.parosproxy.paros.model.SiteMap;
import org.parosproxy.paros.model.SiteNode;
import org.zaproxy.zap.extension.adaptivespider.crawl.Canonicalizer;
import org.zaproxy.zap.extension.adaptivespider.crawl.ScopePolicy;

/** The URLs a crawl that starts from the session takes from the Sites tree. */
class SessionUrlsUnitTest {

    private static HistoryReference ref(int type, String method, String url) throws Exception {
        HistoryReference ref = mock(HistoryReference.class);
        given(ref.getHistoryType()).willReturn(type);
        given(ref.getMethod()).willReturn(method);
        given(ref.getURI()).willReturn(new URI(url, true));
        return ref;
    }

    private static SiteNode node(SiteNode parent, String name, HistoryReference ref) {
        SiteNode node = new SiteNode(null, ref == null ? -1 : ref.getHistoryType(), name);
        if (ref != null) {
            node.setHistoryReference(ref);
        }
        if (parent != null) {
            parent.add(node);
        }
        return node;
    }

    /** A tree with what each spider and the user put in it, and what does not count. */
    private static SiteNode tree() throws Exception {
        SiteNode root = node(null, "Sites", null);
        SiteNode host =
                node(
                        root,
                        "http://site.test",
                        ref(HistoryReference.TYPE_PROXIED, "GET", "http://site.test/"));
        node(host, "GET:about", ref(HistoryReference.TYPE_SPIDER, "GET", "http://site.test/about"));
        SiteNode shop =
                node(
                        host,
                        "shop",
                        ref(HistoryReference.TYPE_CLIENT_SPIDER, "GET", "http://site.test/shop/"));
        node(
                shop,
                "GET:item(id)",
                ref(
                        HistoryReference.TYPE_SPIDER_AJAX,
                        "GET",
                        "http://site.test/shop/item?id=3#reviews"));
        node(
                shop,
                "POST:cart()(qty)",
                ref(HistoryReference.TYPE_SPIDER, "POST", "http://site.test/shop/cart"));
        node(host, "GET:sent", ref(HistoryReference.TYPE_ZAP_USER, "GET", "http://site.test/sent"));
        // The active scanner's and sign-in requests are not what a spider found.
        node(
                host,
                "GET:probe",
                ref(HistoryReference.TYPE_SCANNER, "GET", "http://site.test/probe"));
        node(
                host,
                "GET:login",
                ref(HistoryReference.TYPE_AUTHENTICATION, "GET", "http://site.test/login"));
        // Another node with a URL already listed (fragments differ) adds nothing.
        node(
                host,
                "GET:about2",
                ref(HistoryReference.TYPE_SPIDER, "GET", "http://site.test/about#team"));
        node(
                root,
                "http://elsewhere.test",
                ref(HistoryReference.TYPE_PROXIED, "GET", "http://elsewhere.test/x"));
        return root;
    }

    @Test
    void getUrlsOfTheSpidersAndTheUserInTreeOrderOnceEachWithoutFragments() throws Exception {
        assertThat(
                SessionUrls.of(tree()),
                contains(
                        "http://site.test/",
                        "http://site.test/about",
                        "http://site.test/shop/",
                        "http://site.test/shop/item?id=3",
                        "http://site.test/sent",
                        "http://elsewhere.test/x"));
    }

    @Test
    void anEmptyOrMissingTreeGivesNoUrls() {
        assertThat(SessionUrls.of((SiteMap) null), is(empty()));
        assertThat(SessionUrls.of((SiteNode) null), is(empty()));
        assertThat(SessionUrls.of(node(null, "Sites", null)), is(empty()));
    }

    @Test
    void theCrawlGetsOnlyTheUrlsInItsScope() throws Exception {
        SiteMap map = mock(SiteMap.class);
        SiteNode root = tree();
        given(map.getRoot()).willReturn(root);
        Session session = mock(Session.class);
        given(session.getSiteTree()).willReturn(map);
        Canonicalizer canonicalizer = new Canonicalizer();
        ScopePolicy scope =
                ScopePolicy.excluding(
                        ScopePolicy.origin(canonicalizer.canonicalize("http://site.test/")),
                        List.of("http://site\\.test/sent.*"));
        assertThat(
                ExtensionAdaptiveSpider.sessionUrls(session, canonicalizer, scope),
                contains(
                        "http://site.test/",
                        "http://site.test/about",
                        "http://site.test/shop/",
                        "http://site.test/shop/item?id=3"));
    }
}
