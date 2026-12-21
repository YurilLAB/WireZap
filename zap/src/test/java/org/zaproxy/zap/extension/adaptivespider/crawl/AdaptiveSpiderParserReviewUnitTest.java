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
import static org.hamcrest.Matchers.greaterThan;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.hasItems;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.lessThanOrEqualTo;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.binary;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.links;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.page;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.typed;

import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import net.sf.json.JSONException;
import net.sf.json.JSONObject;
import org.junit.jupiter.api.Test;

/**
 * What a page is read as (review of 19 December 2026): a regular expression in a script does not
 * hide the calls after it, an address a script completes is read, an address is escaped as a
 * browser escapes it, a form that is never closed keeps its fields, and a pattern cannot hold the
 * crawl.
 */
class AdaptiveSpiderParserReviewUnitTest extends CrawlTestBase {

    private final Canonicalizer canon = new Canonicalizer();

    private List<String> endpoints(String js) throws Exception {
        List<String> found = new ArrayList<>();
        JsExtractor.extract(
                canon.canonicalize("http://site.test/app.js"),
                js,
                new DiscoverySource.Sink() {
                    @Override
                    public void link(
                            CanonicalUrl base,
                            String reference,
                            String source,
                            String text,
                            String labels) {
                        found.add("GET " + reference);
                    }

                    @Override
                    public void form(CanonicalUrl base, FormModel form, String source) {}

                    @Override
                    public void note(
                            CanonicalUrl base,
                            String reference,
                            String method,
                            String source,
                            String reason) {
                        found.add("NOTE " + method + " " + reference);
                    }
                });
        return found;
    }

    private static FormModel.Field field(String... attrs) {
        Map<String, String> as = new HashMap<>();
        for (int i = 0; i + 1 < attrs.length; i += 2) {
            as.put(attrs[i], attrs[i + 1]);
        }
        return new FormModel.Field("input", "text", "f", "", false, false, as, List.of());
    }

    private static String describe(HtmlPage page) {
        return page.getForms().stream()
                .map(
                        f ->
                                f.form().getAction()
                                        + " "
                                        + f.form().getFields().stream()
                                                .map(FormModel.Field::name)
                                                .collect(Collectors.joining(","))
                                        + " submits="
                                        + f.form().getSubmits().size())
                .collect(Collectors.joining(" | "));
    }

    // ---------------------------------------------------------------- scripts

    @Test
    void aRegularExpressionWithAQuoteDoesNotHideTheCallsAfterIt() throws Exception {
        // The quote in the class opened a string that swallowed the rest of the script.
        assertThat(
                endpoints("var esc=/[\"'&<>]/g;fetch(\"/api/x\");fetch('/api/y')"),
                contains("GET /api/x", "GET /api/y"));
        assertThat(
                endpoints("function q(s){return /'/.test(s)}\nfetch('/api/z')"),
                contains("GET /api/z"));
        // After an arrow, and as a statement of its own after a block.
        assertThat(
                endpoints(
                        "var bad=list.filter(s=>/[\"']/.test(s));if(a){b()}/'/.test(c)&&d();fetch('/api/w')"),
                contains("GET /api/w"));
    }

    @Test
    void aRegularExpressionWithEscapedSlashesIsNotAComment() throws Exception {
        // \/\// read as a comment to the end of the line: in a minified script, the whole file.
        assertThat(
                endpoints("var abs=/^([a-z][a-z\\d+\\-.]*:)?\\/\\//i;fetch(\"/api/users\");"),
                contains("GET /api/users"));
        assertThat(
                endpoints("if(/^https?:\\/\\//.test(u)){go()}axios.get('/api/items')"),
                contains("GET /api/items"));
    }

    @Test
    void aDivisionIsStillADivision() throws Exception {
        // Control: a slash after a name, a number or a closing bracket divides, so what follows
        // it on the line is read as before.
        assertThat(
                endpoints("var r=a/b/c;fetch('/api/a');var h=(w+1)/2;fetch(\"/api/b\");"),
                contains("GET /api/a", "GET /api/b"));
        assertThat(
                endpoints("var half=total/2, url='/api/c'; fetch(url); x = y / z; fetch('/api/d')"),
                hasItem("GET /api/d"));
        // After an arithmetic operator too: read as an expression, the first slash would run to
        // the one in the address and take its opening quote with it.
        assertThat(
                endpoints("var m=i++ / 2;fetch('/api/e');var k=n- -1 / j;"),
                contains("GET /api/e"));
        assertThat(
                endpoints("var w=a<b / c;fetch(\"/api/f\");var v=d>e / f;"),
                contains("GET /api/f"));
        // And a comment is still a comment.
        assertThat(endpoints("// fetch('/api/no')\nfetch('/api/yes')"), contains("GET /api/yes"));
        assertThat(endpoints("/* fetch('/api/no') */fetch('/api/yes')"), contains("GET /api/yes"));
    }

    @Test
    void anAddressAScriptCompletesIsReadWithItsValuesFilledIn() throws Exception {
        assertThat(
                endpoints("fetch(`/api/users/${id}/orders`)"), contains("GET /api/users/1/orders"));
        // A base the script keeps in a name is the site the script came from.
        assertThat(endpoints("axios.get(`${API}/users?page=${n}`)"), contains("GET /users?page=1"));
        assertThat(
                endpoints("xhr.open('DELETE', `/api/items/${item.id}`)"),
                contains("NOTE DELETE /api/items/1"));
        // Control: outside a call it is any text, and is not reported.
        assertThat(endpoints("const label = `/total/${a}/${b}`;"), is(empty()));
        // Control: one that names another site is not made an address of this one.
        assertThat(endpoints("fetch(`//${cdn}/lib.js`)"), is(empty()));
    }

    @Test
    void fillsTheSubstitutionsOfATemplate() throws Exception {
        assertThat(endpoints("fetch(`/a/${b}/c`)"), contains("GET /a/1/c"));
        assertThat(endpoints("fetch(`${base}/a`)"), contains("GET /a"));
        assertThat(endpoints("fetch(`/a/${x ? {y: 1}.y : 2}/c`)"), contains("GET /a/1/c"));
        assertThat(endpoints("fetch(`/plain`)"), contains("GET /plain"));
        // A substitution that does not close leaves nothing to read.
        assertThat(endpoints("fetch(`/a/${never`)"), is(empty()));
    }

    @Test
    void aRouteBehindARegularExpressionIsCrawled() {
        // The whole way: the script of a page holds an expression, then the call for its data.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                "<script>var q=/[\"']/;"
                                                        + "fetch(`/api/orders/${id}`);"
                                                        + "fetch('/api/list');</script>"))
                        .route("site.test/api/list", r -> page("List", links()))
                        .route("site.test/api/orders/1", r -> page("Order", links()));
        Crawler c = crawl(site, HOST + "/", config());
        assertThat(
                c.getRequestLog().toString(), site.count("GET http://site.test/api/list"), is(1L));
        assertThat(
                c.getRequestLog().toString(),
                site.count("GET http://site.test/api/orders/1"),
                is(1L));
    }

    // ---------------------------------------------------------------- addresses

    @Test
    void anAddressABrowserWouldEscapeIsNotEscapedTwice() throws Exception {
        // The brackets made the whole address be escaped again: q=a%20b became q=a%2520b, a
        // different value, and the page it named was never asked for.
        CanonicalUrl base = canon.canonicalize("http://site.test/dir/page");
        assertThat(
                canon.resolve(base, "/p?filter[status]=open&q=a%20b").getRequestUrl(),
                is("http://site.test/p?filter%5Bstatus%5D=open&q=a%20b"));
        assertThat(
                canon.resolve(base, "/a b/c%2Fd?x=1").getRequestUrl(),
                is("http://site.test/a%20b/c%2Fd?x=1"));
        // A percent sign that escapes nothing is a percent sign.
        assertThat(
                canon.resolve(base, "/p?off=100%&n=[1]").getRequestUrl(),
                is("http://site.test/p?off=100%25&n=%5B1%5D"));
        // Control: an address that needs no escaping is as it was.
        assertThat(
                canon.resolve(base, "/ok?x=%20y").getRequestUrl(),
                is("http://site.test/ok?x=%20y"));
    }

    @Test
    void escapesWhatABrowserEscapes() {
        assertThat(Canonicalizer.escapedAsABrowserDoes("/a b"), is("/a%20b"));
        assertThat(Canonicalizer.escapedAsABrowserDoes("/a%20b"), is("/a%20b"));
        assertThat(Canonicalizer.escapedAsABrowserDoes("/a%zz"), is("/a%25zz"));
        assertThat(Canonicalizer.escapedAsABrowserDoes("/caf\u00e9"), is("/caf%C3%A9"));
        assertThat(
                Canonicalizer.escapedAsABrowserDoes("http://[::1]:8080/a[1]"),
                is("http://[::1]:8080/a%5B1%5D"));
    }

    // ---------------------------------------------------------------- forms

    @Test
    void aFormThatIsNeverClosedKeepsItsFields() {
        // Common in hand-written and generated pages; a browser closes it at the end of the
        // page. Before, the form was read with no field and no button.
        HtmlPage page =
                HtmlPage.parse(
                        "<form method=post action=/save><input name=title>"
                                + "<textarea name=body></textarea>"
                                + "<input type=submit value=Save>");
        assertThat(describe(page), is("/save title,body submits=1"));
        assertThat(page.getControls(), is(empty()));
    }

    @Test
    void anUnclosedFormEndsWhereTheNextFormStarts() {
        // Control: a form inside an unclosed one keeps its own fields, and takes none of the
        // outer form's.
        HtmlPage page =
                HtmlPage.parse(
                        "<p><form method=post action=/one><input name=a>"
                                + "<form method=post action=/two><input name=b>"
                                + "<button>Go</button></form><input name=c>");
        assertThat(describe(page), is("/one a submits=0 | /two b submits=1"));
    }

    @Test
    void aClosedFormIsReadAsBefore() {
        // Control: a control after a closed form is not the form's.
        HtmlPage page = HtmlPage.parse("<form action=/s><input name=q></form><input name=loose>");
        assertThat(describe(page), is("/s q submits=0"));
        assertThat(page.getControls().size(), is(1));
    }

    @Test
    void anUnclosedFormIsFilledAndSentWithItsFields() {
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                "<form method=post action=/note>"
                                                        + "<input name=title>"
                                                        + "<input type=hidden name=kind value=memo>"
                                                        + "<input type=submit value=Save>"))
                        .route("site.test/note", r -> page("Saved", links()));
        Crawler c = crawl(site, HOST + "/", config());
        List<String> bodies =
                site.requests().stream()
                        .filter(r -> r.method.equals("POST") && r.path.equals("/note"))
                        .map(r -> r.body)
                        .collect(Collectors.toList());
        assertThat(c.getRequestLog().toString(), bodies.size(), is(1));
        assertThat(bodies.get(0), matchesPattern("title=[^&]+&kind=memo"));
    }

    // ---------------------------------------------------------------- JSON

    private String shapeOf(String json) throws Exception {
        return new ShapeFingerprinter(canon)
                .fingerprint(
                        canon.canonicalize("http://site.test/api/x"),
                        200,
                        "application/json",
                        json,
                        null,
                        null)
                .getId();
    }

    @Test
    void aLongJsonAnswerIsReadInOnePass() {
        // Just under the 2 MB a document's links are read up to. json-lib copies the rest of the
        // text for every object it meets: it took more than half a minute for this answer, once
        // for its shape and once for its links.
        StringBuilder list = new StringBuilder("[{\"next\":\"/api/page2\"}");
        while (list.length() < 1_900_000) {
            list.append(",{\"a\":1}");
        }
        list.append("]");
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/api/list")))
                        .route(
                                "site.test/api/list",
                                r -> typed("application/json", list.toString()))
                        .route("site.test/api/page2", r -> typed("application/json", "{\"b\":2}"));
        Crawler c =
                assertTimeoutPreemptively(
                        Duration.ofSeconds(30), () -> crawl(site, HOST + "/", config()));
        assertThat(
                c.getRequestLog().toString(), site.count("GET http://site.test/api/page2"), is(1L));
    }

    @Test
    void aByteOrderMarkOrABlankLineDoesNotHideAnApiDescription() {
        // json-lib takes a document only if its first character is a bracket.
        for (String before : List.of("\uFEFF", "\n  ", "\uFEFF\r\n")) {
            FixtureSite site =
                    new FixtureSite()
                            .route("site.test/", r -> page("Home", links("/openapi.json")))
                            .route(
                                    "site.test/openapi.json",
                                    r ->
                                            typed(
                                                    "application/json",
                                                    before
                                                            + "{\"openapi\":\"3.0.0\",\"paths\":"
                                                            + "{\"/api/users/{id}\":{\"get\":"
                                                            + "{\"parameters\":[{\"name\":\"id\","
                                                            + "\"in\":\"path\",\"required\":true,"
                                                            + "\"example\":7}]}}}}\n"))
                            .route(
                                    "site.test/api/users/7",
                                    r -> typed("application/json", "{\"id\":7}"));
            Crawler c = crawl(site, HOST + "/", config());
            assertThat(
                    c.getRequestLog().toString(),
                    site.count("GET http://site.test/api/users/7"),
                    is(1L));
        }
    }

    @Test
    void theVariablesOfAnApiServerAreFilledWithTheirDefaults() {
        // The variable was cut out: /api/{version} became /api/, and every operation of the
        // description was asked for where the site has nothing.
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/openapi.json")))
                        .route(
                                "site.test/openapi.json",
                                r ->
                                        typed(
                                                "application/json",
                                                "{\"openapi\":\"3.0.0\",\"servers\":[{\"url\":"
                                                        + "\"/api/{version}\",\"variables\":"
                                                        + "{\"version\":{\"default\":\"v2\","
                                                        + "\"enum\":[\"v1\",\"v2\"]}}}],"
                                                        + "\"paths\":{\"/users\":{\"get\":{}}}}"))
                        .route(
                                "site.test/api/v2/users",
                                r -> typed("application/json", "{\"users\":[]}"));
        Crawler c = crawl(site, HOST + "/", config());
        assertThat(
                c.getRequestLog().toString(),
                site.count("GET http://site.test/api/v2/users"),
                is(1L));
        assertThat(
                c.getRequestLog().toString(), site.count("GET http://site.test/api/users"), is(0L));
    }

    @Test
    void readsTheAddressOfAnApiServer() {
        assertThat(server("{\"url\":\"https://site.test/v1\"}"), is("https://site.test/v1"));
        assertThat(
                server(
                        "{\"url\":\"https://{host}:{port}/{base}\",\"variables\":{\"host\":"
                                + "{\"default\":\"site.test\"},\"port\":{\"default\":8443},"
                                + "\"base\":{\"enum\":[\"rest\",\"soap\"]}}}"),
                is("https://site.test:8443/rest"));
        // Control: a variable nothing is said of is cut, as before.
        assertThat(server("{\"url\":\"/api/{tenant}/x\"}"), is("/api//x"));
        assertThat(
                server("{\"url\":\"/api/{tenant}\",\"variables\":{\"tenant\":{}}}"), is("/api/"));
    }

    private static String server(String json) {
        return HttpSources.OpenApi.serverUrl((JSONObject) HttpSources.lenientJson(json, false));
    }

    @Test
    void aByteOrderMarkSaysHowABodyIsWritten() {
        // UTF-16, which only the mark says: the header names no character set.
        byte[] wide =
                "\uFEFF{\"next\":\"/api/wide\"}"
                        .getBytes(java.nio.charset.StandardCharsets.UTF_16LE);
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/api/first")))
                        .route("site.test/api/first", r -> binary("application/json", wide))
                        .route("site.test/api/wide", r -> typed("application/json", "{\"b\":2}"));
        Crawler c = crawl(site, HOST + "/", config());
        assertThat(
                c.getRequestLog().toString(), site.count("GET http://site.test/api/wide"), is(1L));
    }

    @Test
    void aJsonAnswerHasTheSameShapeWithAByteOrderMark() throws Exception {
        String plain = shapeOf("{\"id\":1,\"tags\":[\"a\"],\"owner\":{\"name\":\"x\"}}");
        assertThat(
                shapeOf("\uFEFF{\"id\":2,\"tags\":[\"b\"],\"owner\":{\"name\":\"y\"}}\n"),
                is(plain));
        // Control: what is not JSON is still told apart, and another shape is another shape.
        assertThat(shapeOf("not json"), is(not(plain)));
        assertThat(shapeOf("{\"id\":1}"), is(not(plain)));
        assertThat(shapeOf("12"), is(shapeOf("not json")));
    }

    @Test
    void jsonNestedWithoutEndIsNotJson() throws Exception {
        // json-lib overflowed the stack near a thousand levels; the answer was recorded as one
        // whose processing failed, and nothing else of it was read.
        String deep = "[".repeat(5000) + "]".repeat(5000);
        assertThat(shapeOf(deep), is(shapeOf("not json")));
        assertThrows(JSONException.class, () -> HttpSources.lenientJson(deep, false));
        String deepObjects = "{\"a\":".repeat(3000) + "1" + "}".repeat(3000);
        assertThrows(JSONException.class, () -> HttpSources.lenientJson(deepObjects, false));
        // Control: ordinary nesting is read by both readers.
        String nested = "{\"a\":".repeat(40) + "1" + "}".repeat(40);
        assertThat(HttpSources.strictJson(nested) instanceof Map, is(true));
        assertThat(HttpSources.lenientJson(nested, true).isEmpty(), is(false));
    }

    @Test
    void whatIsNotStrictJsonIsStillReadForItsLinks() {
        // Control: names without quotes and single quotes are left to json-lib, as before.
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/api/loose")))
                        .route(
                                "site.test/api/loose",
                                r -> typed("application/json", "{next:'/api/after', n: 1}"))
                        .route("site.test/api/after", r -> typed("application/json", "{\"b\":2}"));
        Crawler c = crawl(site, HOST + "/", config());
        assertThat(
                c.getRequestLog().toString(), site.count("GET http://site.test/api/after"), is(1L));
    }

    @Test
    void theLinksOfAnApiAnswerAreReadUnderTheNamesApisGiveThem() {
        // Only "url", "href" and a few relations were read: none of the links of an answer
        // written as most APIs write them.
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/api/orders")))
                        .route(
                                "site.test/api/orders",
                                r ->
                                        typed(
                                                "application/json",
                                                "{\"items\":[{\"id\":1,\"html_url\":\"/orders/1\","
                                                        + "\"invoiceUrl\":\"/orders/1/invoice\","
                                                        + "\"download_uri\":\"/orders/1/export\","
                                                        + "\"title\":\"/not/a/link\"}],"
                                                        + "\"links\":{\"first\":\"/api/orders?page=1\","
                                                        + "\"last\":\"/api/orders?page=9\"},"
                                                        + "\"attachment_urls\":[\"/files/a\",\"/files/b\"],"
                                                        + "\"curl\":\"see the documentation\"}"))
                        .prefix("site.test/orders/", r -> page("Order", links()))
                        .prefix("site.test/files/", r -> page("File", links()));
        Crawler c = crawl(site, HOST + "/", config());
        List<String> asked =
                site.requests().stream()
                        .map(
                                r ->
                                        r.path
                                                + (r.query == null || r.query.isEmpty()
                                                        ? ""
                                                        : "?" + r.query))
                        .collect(Collectors.toList());
        assertThat(
                c.getRequestLog().toString(),
                asked,
                hasItems(
                        "/orders/1",
                        "/orders/1/invoice",
                        "/orders/1/export",
                        "/api/orders?page=1",
                        "/api/orders?page=9",
                        "/files/a",
                        "/files/b"));
        // Control: a value under another name is not a link, whatever it looks like.
        assertThat(asked, not(hasItem("/not/a/link")));
    }

    @Test
    void tellsTheKeysThatNameAnAddress() {
        for (String key :
                List.of(
                        "url",
                        "href",
                        "next",
                        "first",
                        "html_url",
                        "avatarUrl",
                        "URLS",
                        "selfLink")) {
            assertThat(key, HttpSources.JsonLinks.isLinkKey(key), is(true));
        }
        for (String key : List.of("title", "name", "id", "status", "description", "urlencoded")) {
            assertThat(key, HttpSources.JsonLinks.isLinkKey(key), is(false));
        }
    }

    @Test
    void aLongDocumentThatIsNotStrictJsonIsNotGivenToJsonLib() {
        // It would hold the crawl: what the spider's own reader cannot take is read by json-lib
        // only while it is short enough for it.
        StringBuilder loose = new StringBuilder("[{next:'/api/after'}");
        while (loose.length() < 1_900_000) {
            loose.append(",{a:1}");
        }
        loose.append("]");
        assertThat(HttpSources.strictJson(loose.toString()), is(nullValue()));
        assertThrows(
                JSONException.class,
                () ->
                        assertTimeoutPreemptively(
                                Duration.ofSeconds(10),
                                () -> HttpSources.lenientJson(loose.toString(), true)));
    }

    // ---------------------------------------------------------------- patterns

    @Test
    void aPatternThatRepeatsWithoutEndIsNotBuilt() {
        // Three counted groups, each inside the last, around nothing: the value is built in
        // 50000^3 steps and never grows, so no length limit stops it. It held the crawl for as
        // long as the page liked.
        FormModel.Field f = field("pattern", "(?:(?:(?:){50000}){50000}){50000}x");
        String value =
                assertTimeoutPreemptively(
                        Duration.ofSeconds(10), () -> FormFiller.constrain(f, "hello"));
        assertThat(value, is("hello"));
        assertThat(
                FormFiller.repetitionCost("(?:(?:(?:){50000}){50000}){50000}x"),
                greaterThan(100_000L));
    }

    @Test
    void countsTheRepetitionsAPatternAsksFor() {
        assertThat(FormFiller.repetitionCost("\\d{4}-\\d{2}-\\d{2}"), lessThanOrEqualTo(100L));
        assertThat(FormFiller.repetitionCost("[A-Z]{3}[0-9]{5,8}"), lessThanOrEqualTo(100L));
        assertThat(FormFiller.repetitionCost("(ab){200}{600}"), greaterThan(100_000L));
        // A count inside a class or after a backslash is text.
        assertThat(FormFiller.repetitionCost("[{99999}]\\{99999}"), lessThanOrEqualTo(100L));
        assertThat(FormFiller.repetitionCost(""), lessThanOrEqualTo(1L));
    }

    @Test
    void anOrdinaryPatternIsStillHonoured() {
        // Control: the guard does not cost a field its pattern.
        assertThat(
                FormFiller.constrain(field("pattern", "\\d{4}-\\d{2}-\\d{2}"), "hello"),
                matchesPattern("\\d{4}-\\d{2}-\\d{2}"));
        assertThat(
                FormFiller.constrain(field("pattern", "[A-Z]{3}[0-9]{5}"), "hello"),
                matchesPattern("[A-Z]{3}[0-9]{5}"));
    }

    @Test
    void aMaxlengthThatIsNotALengthIsNoLimit() {
        // maxlength="-1" is a common way to write "no limit", and a browser reads it so.
        assertThat(FormFiller.constrain(field("maxlength", "-1"), "hello"), is("hello"));
        assertThat(FormFiller.constrain(field("maxlength", "-5"), "hello"), is(not("")));
        // Control: a real limit still cuts.
        assertThat(FormFiller.constrain(field("maxlength", "3"), "hello"), is("hel"));
    }
}
