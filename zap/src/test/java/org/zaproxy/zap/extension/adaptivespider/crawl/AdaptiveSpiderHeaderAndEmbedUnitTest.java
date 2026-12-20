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

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.is;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.links;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.page;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.typed;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Pages named only in response header fields ({@code Link}, {@code Refresh}) and pages that make
 * the images and media a page embeds. Static files stay unfetched.
 */
class AdaptiveSpiderHeaderAndEmbedUnitTest extends CrawlTestBase {

    private static long arrivals(FixtureSite site, String prefix) {
        return site.arrivals().stream().filter(a -> a.startsWith(prefix)).count();
    }

    @Test
    void pagesNamedOnlyInLinkAndRefreshFieldsAreCrawledButAShortlinkIsNot() {
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/access")))
                        .route(
                                "site.test/access",
                                r -> {
                                    FixtureSite.Response response =
                                            page("Access", "<p>Step-free throughout.</p>");
                                    response.headers.put(
                                            "Link",
                                            "</large-print>; rel=\"alternate\"; title=\"Large"
                                                    + " print\", </access?p=7>; rel=shortlink,"
                                                    + " </style.css>; rel=preload; as=style");
                                    response.headers.put("Refresh", "3; url=/late-tickets");
                                    return response;
                                })
                        .route("site.test/large-print", r -> page("Large print", "<p>24 pt.</p>"))
                        .route("site.test/late-tickets", r -> page("Late", "<p>Free.</p>"));
        crawl(site, HOST + "/", config());
        assertThat(arrivals(site, "GET http://site.test/large-print"), is(1L));
        assertThat(arrivals(site, "GET http://site.test/late-tickets"), is(1L));
        assertThat(arrivals(site, "GET http://site.test/access?p=7"), is(0L));
        assertThat(arrivals(site, "GET http://site.test/style.css"), is(0L));
    }

    @Test
    void pagesThatMakeEmbeddedImagesAreCrawledAndStaticFilesAreNot() {
        String gallery =
                "<img src=\"/thumbnail?id=4\" alt=\"\">"
                        + "<img src=\"/media/photo.png\" srcset=\"/avatar?u=7 2x, /media/big.png"
                        + " 3x\">"
                        + "<picture><source srcset=\"/banner?w=800 800w\"></picture>"
                        + "<object data=\"/chart?id=1\"></object><embed src=\"/media/tour.mp4\">"
                        + "<img src=\"/items/5/delete\">";
        FixtureSite site = new FixtureSite().route("site.test/", r -> page("Gallery", gallery));
        for (String made : List.of("thumbnail", "avatar", "banner", "chart")) {
            site.route("site.test/" + made, r -> page(made, "<p>Made for " + r.query + ".</p>"));
        }
        Crawler c = crawl(site, HOST + "/", config());
        for (String made :
                List.of("/thumbnail?id=4", "/avatar?u=7", "/banner?w=800", "/chart?id=1")) {
            assertThat(made, arrivals(site, "GET http://site.test" + made), is(1L));
        }
        assertThat(arrivals(site, "GET http://site.test/media/"), is(0L));
        // An image address that deletes is judged like any link: never sent.
        assertThat(arrivals(site, "GET http://site.test/items/5/delete"), is(0L));
        assertThat(
                c.getEvidence().getSkippedActions().stream()
                        .anyMatch(s -> s.url().endsWith("/items/5/delete")),
                is(true));
    }

    /** A path of letters, one per number: distinct pages, no numeric IDs to fold together. */
    private static String lettered(String prefix, int i) {
        return prefix + (char) ('a' + i / 676) + (char) ('a' + i / 26 % 26) + (char) ('a' + i % 26);
    }

    @Test
    void aGalleryNearThePageLeadCapLeavesRoomForTheLinksOfOtherSources() {
        // Enough links and images to pass the cap: the images are read after every other source,
        // so the page named in a header field is queued and only images are left out.
        StringBuilder body = new StringBuilder();
        for (int i = 0; i < Crawler.MAX_PAGE_LEADS - 100; i++) {
            body.append("<a href=\"").append(lettered("/p/x", i)).append("\">p</a>");
        }
        for (int i = 0; i < HtmlPage.MAX_EMBEDS; i++) {
            body.append("<img src=\"").append(lettered("/t/y", i)).append("\" alt=\"\">");
        }
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r -> {
                                    FixtureSite.Response stock = page("Stock", body.toString());
                                    stock.headers.put(
                                            "Link", "</api/stock.json>; rel=\"alternate\"");
                                    return stock;
                                })
                        .route(
                                "site.test/api/stock.json",
                                r -> typed("application/json", "{\"items\": []}"));
        Crawler c = crawl(site, HOST + "/", config());
        assertThat(arrivals(site, "GET http://site.test/api/stock.json"), is(1L));
        // The page did pass the cap: what was left out was counted.
        assertThat(
                c.getEvidence().getGaps().stream()
                        .anyMatch(
                                g ->
                                        g.kind().equals("cap")
                                                && g.reason().contains("not queued (cap 2000")),
                is(true));
    }

    @Test
    void linkFieldValuesAreSplitOnlyOutsideAngleBracketsAndQuotes() {
        assertThat(
                HttpSources.Headers.linkTargets(
                        "</a,b>; rel=\"next\"; title=\"x, y\", </c>; rel=\"alternate stylesheet\""),
                contains("/a,b", "/c"));
        assertThat(
                HttpSources.Headers.linkTargets(
                        "</p>; REL=Prev, </q>;rel=canonical, </r>; rel=\"shortlink\" ; rel=next"),
                contains("/p", "/q"));
        assertThat(HttpSources.Headers.linkTargets("</s>; title=\"rel=next\"; rel=icon"), empty());
        // A quoted title holds a comma and what looks like another link: neither ends the
        // parameters.
        assertThat(
                HttpSources.Headers.linkTargets("</x>; title=\"a, </evil>; rel=next\"; rel=next"),
                contains("/x"));
        // A relation written inside a quoted parameter is text, not the link's relation.
        assertThat(
                HttpSources.Headers.linkTargets("</y>; title=\"x; rel=next\"; rel=shortlink"),
                empty());
        assertThat(HttpSources.Headers.linkTargets("</t; rel=next"), empty());
        assertThat(HttpSources.Headers.linkTargets(""), empty());
        StringBuilder many = new StringBuilder();
        for (int i = 0; i < 200; i++) {
            many.append("</n").append(i).append(">; rel=next, ");
        }
        assertThat(
                HttpSources.Headers.linkTargets(many.toString()).size(),
                is(HttpSources.Headers.MAX_LINKS));
        assertThat(
                HtmlPage.srcset(" /a.png 1x ,/b?w=2   2x,, /c"),
                contains("/a.png", "/b?w=2", "/c"));
        // One page gives at most MAX_EMBEDS addresses, however many images and candidates it has.
        StringBuilder gallery = new StringBuilder("<html><body>");
        for (int i = 0; i < 300; i++) {
            gallery.append("<img src=\"/i")
                    .append(i)
                    .append("\" srcset=\"/s")
                    .append(i)
                    .append(" 2x, /l")
                    .append(i)
                    .append(" 3x\">");
        }
        assertThat(
                HtmlPage.parse(gallery + "</body></html>").getEmbedSrcs().size(),
                is(HtmlPage.MAX_EMBEDS));
    }

    @Test
    void srcsetAndRefreshValuesAreReadAsABrowserReadsThem() {
        // A comma inside a candidate's URL (a data: URL, a crop list) is part of the URL.
        assertThat(
                HtmlPage.srcset("data:image/gif;base64,R0lGODlhAQABAAAAACw= 1x, /hi.png 2x"),
                contains("data:image/gif;base64,R0lGODlhAQABAAAAACw=", "/hi.png"));
        assertThat(
                HtmlPage.srcset("/i?crop=faces,edges&w=4 400w,/i?crop=faces,edges&w=8 800w"),
                contains("/i?crop=faces,edges&w=4", "/i?crop=faces,edges&w=8"));
        assertThat(HtmlPage.srcset("/a.png,, /b.png 2x"), contains("/a.png", "/b.png"));
        assertThat(HtmlPage.srcset("/a.png 1x (x, y), /b.png"), contains("/a.png", "/b.png"));
        assertThat(HtmlPage.srcset(" , ,"), empty());

        assertThat(HtmlPage.refreshUrl("5; url=/next"), is("/next"));
        assertThat(HtmlPage.refreshUrl("0; URL = '/quoted' x"), is("/quoted"));
        assertThat(HtmlPage.refreshUrl("0;url=\"/unclosed"), is("/unclosed"));
        assertThat(HtmlPage.refreshUrl("0; /bare"), is("/bare"));
        assertThat(HtmlPage.refreshUrl("3, '/after-comma'"), is("/after-comma"));
        assertThat(HtmlPage.refreshUrl("1.5 /half"), is("/half"));
        assertThat(HtmlPage.refreshUrl("0;urlx=/y"), is("urlx=/y"));
        assertThat(HtmlPage.refreshUrl("10"), is((String) null));
        assertThat(HtmlPage.refreshUrl("0; url="), is((String) null));
        assertThat(HtmlPage.refreshUrl("url=/no-delay"), is((String) null));
        assertThat(HtmlPage.refreshUrl("5x; url=/bad-delay"), is((String) null));
    }

    @Test
    void anImageGivenAsADataUrlInASrcsetSendsNothing() {
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Avatars",
                                                "<img srcset=\"data:image/gif;base64,"
                                                        + "R0lGODlhAQABAAAAACw= 1x, /avatar?u=7"
                                                        + " 2x\"><img src=\"/media/photo.avif\">"
                                                        + "<img src=\"/media/scan.jxl\">"))
                        .route("site.test/avatar", r -> typed("image/png", "png"));
        crawl(site, HOST + "/", config());
        assertThat(arrivals(site, "GET http://site.test/avatar?u=7"), is(1L));
        assertThat(arrivals(site, "GET http://site.test/R0lGOD"), is(0L));
        assertThat(arrivals(site, "GET http://site.test/media/"), is(0L));
    }

    @Test
    void oneAnswerGivesAtMostTheLinkCapHoweverManyLinkFieldsItHas() {
        List<String[]> fields = new ArrayList<>();
        for (int f = 0; f < 3; f++) {
            StringBuilder value = new StringBuilder();
            for (int i = 0; i < 40; i++) {
                value.append("</f").append(f).append("n").append(i).append(">; rel=next, ");
            }
            fields.add(new String[] {"Link", value.toString()});
        }
        DiscoverySource.Page page = mock(DiscoverySource.Page.class);
        given(page.getResponseHeaders()).willReturn(fields);
        DiscoverySource.Sink sink = mock(DiscoverySource.Sink.class);
        new HttpSources.Headers().discover(page, sink);
        verify(sink, times(HttpSources.Headers.MAX_LINKS))
                .link(any(), anyString(), anyString(), anyString(), anyString());
    }
}
