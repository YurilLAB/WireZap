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
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.is;

import java.util.Set;
import org.junit.jupiter.api.Test;

/** Unit tests of {@link TemplateLearner} (rule 4) and {@link ShapeFingerprinter} (rule 2). */
class TemplateLearnerUnitTest {

    private final Canonicalizer canon = new Canonicalizer();
    private final ShapeFingerprinter fp = new ShapeFingerprinter(canon);

    private CanonicalUrl url(String u) throws Exception {
        return canon.canonicalize(u);
    }

    private Shape html(String u, String body) throws Exception {
        return fp.fingerprint(url(u), 200, "text/html", body, null, HtmlPage.parse(body));
    }

    private static String news(int id) {
        return FixtureSite.layout(
                "News " + id,
                "<p>Story "
                        + id
                        + "</p>"
                        + FixtureSite.links("/news?id=" + (id - 1), "/news?id=" + (id + 1)));
    }

    @Test
    void textTitlesAndNumbersInLinksDoNotChangeTheShape() throws Exception {
        assertThat(
                html("http://s.test/news?id=1", news(1)).getId(),
                is(html("http://s.test/news?id=2", news(2)).getId()));
        assertThat(
                html("http://s.test/news?id=0", news(0)).getId(),
                is(html("http://s.test/news?id=7", news(7)).getId()));
    }

    @Test
    void aNewFormFieldOrLinkChangesTheShape() throws Exception {
        String a = FixtureSite.layout("A", "<form><input name=\"q\"></form>");
        String b = FixtureSite.layout("A", "<form><input name=\"q\"><input name=\"r\"></form>");
        String c = FixtureSite.layout("A", "<form><input name=\"q\"></form><a href=\"/x\">x</a>");
        String id = html("http://s.test/", a).getId();
        assertThat(html("http://s.test/", b).getId().equals(id), is(false));
        assertThat(html("http://s.test/", c).getId().equals(id), is(false));
    }

    @Test
    void randomTokenValuesDoNotChangeTheShape() throws Exception {
        String a =
                FixtureSite.layout("A", "<a href=\"/doc/8f14e45fceea167a5a36dedd4bea2543\">d</a>");
        String b =
                FixtureSite.layout("A", "<a href=\"/doc/c9f0f895fb98ab9159f51fd0297e236d\">d</a>");
        assertThat(html("http://s.test/", a).getId(), is(html("http://s.test/", b).getId()));
    }

    @Test
    void generalisesOnlyAfterTwoInstancesShareAShape() throws Exception {
        TemplateLearner l = new TemplateLearner(canon, 3);
        CanonicalUrl one = url("http://s.test/news?id=1");
        CanonicalUrl two = url("http://s.test/news?id=2");
        assertThat(l.templateKey("GET", one, ""), is("GET http://s.test/news?id=1"));
        assertThat(l.observe("GET", one, "", html(one.toString(), news(1))), is(Set.of()));
        assertThat(l.templateKey("GET", two, ""), is("GET http://s.test/news?id=2"));
        assertThat(l.observe("GET", two, "", html(two.toString(), news(2))), is(Set.of("q:id:0")));
        assertThat(l.templateKey("GET", one, ""), is("GET http://s.test/news?id={n}"));
        TemplateLearner.Stats st = l.stats("GET", url("http://s.test/news?id=9"), "");
        assertThat(st.fetched(), is(2));
        assertThat(st.shapes(), is(1));
        assertThat(st.noNewShapeRun(), is(1));
    }

    @Test
    void differentShapesKeepTheValuesLiteral() throws Exception {
        TemplateLearner l = new TemplateLearner(canon, 3);
        CanonicalUrl a = url("http://s.test/view?mode=1");
        CanonicalUrl b = url("http://s.test/view?mode=2");
        l.observe(
                "GET", a, "", html(a.toString(), FixtureSite.layout("L", "<a href=\"/l\">l</a>")));
        assertThat(
                l.observe(
                        "GET",
                        b,
                        "",
                        html(
                                b.toString(),
                                FixtureSite.layout("F", "<form><input name=\"f\"></form>"))),
                is(Set.of()));
        assertThat(l.templateKey("GET", b, ""), is("GET http://s.test/view?mode=2"));
    }

    @Test
    void wordsAreNeverGeneralised() throws Exception {
        TemplateLearner l = new TemplateLearner(canon, 3);
        CanonicalUrl a = url("http://s.test/index.php?page=news");
        CanonicalUrl b = url("http://s.test/index.php?page=admin");
        String same = FixtureSite.layout("P", "<p>x</p>");
        l.observe("GET", a, "", html(a.toString(), same));
        assertThat(l.observe("GET", b, "", html(b.toString(), same)), is(Set.of()));
        assertThat(l.templateKey("GET", b, ""), is("GET http://s.test/index.php?page=admin"));
        assertThat(l.stats("GET", b, "").fetched(), is(1));
    }

    @Test
    void pathSegmentsGeneraliseAndSessionPathParametersAreIgnored() throws Exception {
        TemplateLearner l = new TemplateLearner(canon, 3);
        String same = FixtureSite.layout("P", "<p>x</p>");
        CanonicalUrl a = url("http://s.test/item/5/view;jsessionid=AB12");
        CanonicalUrl b = url("http://s.test/item/6/view");
        l.observe("GET", a, "", html(a.toString(), same));
        l.observe("GET", b, "", html(b.toString(), same));
        assertThat(l.templateKey("GET", b, ""), is("GET http://s.test/item/{n}/view"));
        assertThat(
                l.templateKey("GET", url("http://s.test/item/new/view"), ""),
                is("GET http://s.test/item/new/view"));
        assertThat(l.stats("GET", url("http://s.test/item/new/view"), "").fetched(), is(0));
    }

    @Test
    void valueClasses() {
        assertThat(ValueClass.of("123"), is(ValueClass.NUMERIC));
        assertThat(ValueClass.of("-1"), is(ValueClass.NUMERIC));
        assertThat(ValueClass.of("2026-12"), is(ValueClass.DATE));
        assertThat(ValueClass.of("2026-12-10"), is(ValueClass.DATE));
        assertThat(ValueClass.of("123e4567-e89b-12d3-a456-426614174000"), is(ValueClass.UUID));
        assertThat(ValueClass.of("8f14e45fceea167a"), is(ValueClass.HEX));
        assertThat(ValueClass.of("Zq8vK2mXp9LwR4tN"), is(ValueClass.RANDOM));
        assertThat(ValueClass.of("news"), is((ValueClass) null));
        assertThat(ValueClass.of("my-first-post-2026"), is((ValueClass) null));
        assertThat(ValueClass.of("international"), is((ValueClass) null));
        assertThat(Set.<String>of(), is(empty()));
    }
}
