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
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.is;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.page;

import java.util.List;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/**
 * Which controls a form submits (review of 19 December 2026): a control names its form with {@code
 * form="id"} wherever it sits in the page, as in a browser. A button outside the {@code <form>}
 * element is the form's button: its label decides the form's class, and its name and value are sent
 * with the form.
 */
class AdaptiveSpiderFormControlsUnitTest extends CrawlTestBase {

    private static List<String> fieldNames(FormModel form) {
        return form.getFields().stream().map(FormModel.Field::name).collect(Collectors.toList());
    }

    private static List<String> submitLabels(FormModel form) {
        return form.getSubmits().stream().map(FormModel.Submit::label).collect(Collectors.toList());
    }

    @Test
    void aControlBelongsToTheFormItNames() {
        HtmlPage page =
                HtmlPage.parse(
                        "<input name=\"before\" form=\"cart\">"
                                + "<form id=\"cart\" method=\"post\" action=\"/cart\">"
                                + "<input name=\"qty\">"
                                + "<input name=\"coupon\" form=\"other\">"
                                + "<button form=\"other\">Apply coupon</button>"
                                + "<button name=\"own\" form=\"cart\">Update</button>"
                                + "</form>"
                                + "<form id=\"other\" action=\"/coupon\"><input name=\"code\"></form>"
                                + "<select name=\"gift\" form=\"cart\"><option>yes</option></select>"
                                + "<textarea name=\"note\" form=\"cart\"></textarea>"
                                + "<button name=\"checkout\" form=\"cart\">Check out</button>"
                                + "<input name=\"lost\" form=\"nowhere\">"
                                + "<button form=\"nowhere\">Nothing</button>");
        FormModel cart = page.getForms().get(0).form();
        assertThat(fieldNames(cart), contains("before", "qty", "gift", "note"));
        assertThat(submitLabels(cart), contains("Update", "Check out"));
        FormModel other = page.getForms().get(1).form();
        // In document order: the two controls inside the cart's element come first.
        assertThat(fieldNames(other), contains("coupon", "code"));
        assertThat(submitLabels(other), contains("Apply coupon"));
    }

    @Test
    void theFirstFormWithAnIdOwnsIt() {
        HtmlPage page =
                HtmlPage.parse(
                        "<form id=\"f\" action=\"/one\"><input name=\"a\"></form>"
                                + "<form id=\"f\" action=\"/two\"><input name=\"b\"></form>"
                                + "<button form=\"f\">Go</button>");
        assertThat(submitLabels(page.getForms().get(0).form()), contains("Go"));
        assertThat(submitLabels(page.getForms().get(1).form()), is(empty()));
    }

    @Test
    void aFormWhoseButtonSitsOutsideItIsJudgedByThatButton() {
        // Before, the form had no button the crawl knew: it was sent as a plain change, and what
        // the site got was a request without the button that names the action.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Item",
                                                "<form id=\"item\" method=\"post\" action=\"/items/3\">"
                                                        + "<input name=\"title\" value=\"Rope\"></form>"
                                                        + "<div class=\"toolbar\">"
                                                        + "<button form=\"item\" name=\"op\" value=\"delete\">Delete item</button>"
                                                        + "</div>"))
                        .route("site.test/items/3", r -> page("Done", "<p>done</p>"));
        Crawler c = crawl(site, HOST + "/", config());
        assertThat(
                site.requests().stream()
                        .filter(r -> !"GET".equals(r.method))
                        .map(FixtureSite.Request::toString)
                        .collect(Collectors.toList()),
                is(empty()));
        assertThat(
                c.getEvidence().getSkippedActions().stream()
                        .map(s -> s.method() + " " + s.url() + " " + s.riskClass())
                        .collect(Collectors.toList()),
                hasItem("POST http://site.test/items/3 DESTRUCTIVE"));
    }

    @Test
    void aButtonOutsideItsFormIsSentWithTheForm() {
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Note",
                                                "<form id=\"note\" method=\"post\" action=\"/notes\">"
                                                        + "<input name=\"title\"></form>"
                                                        + "<textarea name=\"text\" form=\"note\"></textarea>"
                                                        + "<button form=\"note\" name=\"op\" value=\"save\">Save note</button>"))
                        .route("site.test/notes", r -> page("Saved", "<p>saved</p>"));
        crawl(site, HOST + "/", config());
        List<FixtureSite.Request> posts =
                site.requests().stream()
                        .filter(r -> "POST".equals(r.method))
                        .collect(Collectors.toList());
        assertThat(posts.size(), is(1));
        assertThat(posts.get(0).params.keySet(), contains("title", "text", "op"));
        assertThat(posts.get(0).params.get("op"), is("save"));
    }
}
