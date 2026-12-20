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
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import net.sf.json.JSONObject;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.network.HttpMalformedHeaderException;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpResponseHeader;
import org.zaproxy.zap.extension.adaptivespider.crawl.Canonicalizer;
import org.zaproxy.zap.extension.adaptivespider.crawl.CrawlClock;
import org.zaproxy.zap.extension.adaptivespider.crawl.CrawlConfig;
import org.zaproxy.zap.extension.adaptivespider.crawl.Crawler;
import org.zaproxy.zap.extension.adaptivespider.crawl.Identity;
import org.zaproxy.zap.extension.adaptivespider.crawl.RiskClass;
import org.zaproxy.zap.extension.adaptivespider.crawl.ScopePolicy;
import org.zaproxy.zap.extension.api.ApiException;
import org.zaproxy.zap.extension.api.ApiResponse;
import org.zaproxy.zap.utils.I18N;

/** The attackSurface view and the risk classes sendObserved takes. */
class AdaptiveSpiderAttackSurfaceApiUnitTest {

    private static I18N saved;

    @BeforeAll
    static void setMessages() {
        saved = Constant.messages;
        Constant.messages = new I18N(Locale.ENGLISH);
    }

    @AfterAll
    static void restoreMessages() {
        Constant.messages = saved;
    }

    private final List<String> sent = new ArrayList<>();

    /** A site with a page, a change form, a sign-out link, and a link out of scope. */
    private Crawler crawl() throws Exception {
        AtomicInteger history = new AtomicInteger();
        CrawlClock clock =
                new CrawlClock() {
                    private long now = 1_000_000;

                    @Override
                    public long millis() {
                        return now;
                    }

                    @Override
                    public void sleep(long millis) {
                        now += Math.max(0, millis);
                    }
                };
        Canonicalizer canonicalizer = new Canonicalizer();
        Crawler c =
                new Crawler(
                        CrawlConfig.builder().probeWellKnown(false).build(),
                        canonicalizer.canonicalize("http://site.test/"),
                        ScopePolicy.origin(canonicalizer.canonicalize("http://site.test/")),
                        canonicalizer,
                        List.of(Identity.guest()),
                        (msg, identity) -> answer(msg),
                        msg -> history.incrementAndGet(),
                        clock,
                        7L,
                        key -> {});
        c.run();
        return c;
    }

    private void answer(HttpMessage msg) throws IOException {
        String path = msg.getRequestHeader().getURI().getPath();
        sent.add(msg.getRequestHeader().getMethod() + " " + path);
        String html;
        int status = 200;
        switch (path) {
            case "/":
                html =
                        "<a href=\"/about\">About</a><a href=\"/logout\">Log out</a>"
                                + "<a href=\"http://elsewhere.test/\">Elsewhere</a>"
                                + "<form method=\"post\" action=\"/comment\"><input name=\"text\">"
                                + "<button>Post comment</button></form>";
                break;
            case "/about":
            case "/comment":
                html = "<p>" + path + "</p>";
                break;
            default:
                status = 404;
                html = "<p>no</p>";
        }
        String body = "<html><head><title>t</title></head><body>" + html + "</body></html>";
        try {
            msg.setResponseHeader(
                    new HttpResponseHeader(
                            "HTTP/1.1 "
                                    + status
                                    + (status == 200 ? " OK" : " Not Found")
                                    + "\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Length: "
                                    + body.length()
                                    + "\r\n\r\n"));
        } catch (HttpMalformedHeaderException e) {
            throw new IOException(e);
        }
        msg.setResponseBody(body);
    }

    private static List<JSONObject> items(ApiResponse list) {
        List<JSONObject> out = new ArrayList<>();
        for (ApiResponse item : ((org.zaproxy.zap.extension.api.ApiResponseList) list).getItems()) {
            out.add((JSONObject) item.toJSON());
        }
        return out;
    }

    private static JSONObject item(List<JSONObject> items, String method, String url) {
        for (JSONObject o : items) {
            if (o.getString("method").equals(method) && o.getString("url").equals(url)) {
                return o;
            }
        }
        throw new AssertionError("no item " + method + " " + url + " in " + items);
    }

    @Test
    void theAttackSurfaceListsWhatWasSentWhatWasRefusedAndWhatIsUnverified() throws Exception {
        Crawler c = crawl();
        List<JSONObject> items = items(AdaptiveSpiderAPI.attackSurface(c));
        JSONObject home = item(items, "GET", "http://site.test/");
        assertThat(home.getString("state"), is("executed"));
        assertThat(home.getString("activeScan"), is("inSitesTree"));
        JSONObject comment = item(items, "POST", "http://site.test/comment");
        assertThat(comment.getString("state"), is("observed"));
        assertThat(comment.getString("riskClass"), is("CHANGE"));
        assertThat(comment.getString("body"), containsString("text="));
        assertThat(comment.getString("activeScan"), is("needsAuthorisation"));
        assertThat(comment.getLong("observedId") > 0, is(true));
        JSONObject logout = item(items, "GET", "http://site.test/logout");
        assertThat(logout.getString("riskClass"), is("END_SESSION"));
        // Out of scope is not attack surface.
        assertThat(
                items.stream().anyMatch(o -> o.getString("url").contains("elsewhere.test")),
                is(false));
        assertThat(sent.contains("POST /comment"), is(false));
    }

    @Test
    void anAuthorisedSendMovesTheRequestToExecuted() throws Exception {
        Crawler c = crawl();
        c.sendObserved(EnumSet.of(RiskClass.CHANGE), Set.of());
        JSONObject comment =
                item(items(AdaptiveSpiderAPI.attackSurface(c)), "POST", "http://site.test/comment");
        assertThat(comment.getString("state"), is("executed"));
        assertThat(comment.getString("activeScan"), is("inSitesTree"));
        assertThat(comment.getString("authorisation"), is("sent"));
        assertThat(comment.getInt("status"), is(200));
        assertThat(sent.contains("POST /comment"), is(true));
        assertThat(sent.contains("GET /logout"), is(false));
    }

    @Test
    void theRiskClassesMustBeNamedAndKnown() throws Exception {
        assertThat(
                AdaptiveSpiderAPI.riskClasses(" change , SIGN_IN"),
                is(EnumSet.of(RiskClass.CHANGE, RiskClass.SIGN_IN)));
        for (String bad : new String[] {"", " , ", "CHANGES", "change;read", "all"}) {
            ApiException e =
                    assertThrows(ApiException.class, () -> AdaptiveSpiderAPI.riskClasses(bad));
            assertThat(bad, e.getType(), is(ApiException.Type.ILLEGAL_PARAMETER));
        }
    }
}
