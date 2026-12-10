/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The ZAP Development Team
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
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;
import static org.hamcrest.Matchers.sameInstance;
import static org.hamcrest.Matchers.startsWith;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.page;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/**
 * The action policy (review of 10 December 2026): a read-only crawl sends no change, and a change
 * allowlist limits where changes go. The risk classes are heuristics, so these are the controls
 * that hold when an action is named neutrally.
 */
class AdaptiveSpiderActionPolicyUnitTest extends CrawlTestBase {

    /**
     * Reads (a link, a GET search form) and changes, one of them named neutrally: "Process" posts
     * to /admin/process, which no word rule can tell from an ordinary change.
     */
    private static FixtureSite site() {
        return new FixtureSite()
                .route(
                        "site.test/",
                        r ->
                                page(
                                        "Home",
                                        "<a href=\"/about\">About</a>"
                                                + "<form action=\"/find\"><input name=\"q\"></form>"
                                                + "<form method=\"post\" action=\"/comment\"><input name=\"name\">"
                                                + "<textarea name=\"text\"></textarea><button>Post comment</button></form>"
                                                + "<form method=\"post\" action=\"/profile\"><input name=\"nickname\">"
                                                + "<button>Save</button></form>"
                                                + "<form method=\"post\" action=\"/items/1\"><input type=\"hidden\" name=\"_method\" value=\"PUT\">"
                                                + "<input name=\"title\"><button>Update</button></form>"
                                                + "<form method=\"post\" action=\"/admin/process\"><input type=\"hidden\" name=\"id\" value=\"7\">"
                                                + "<button>Process</button></form>"))
                .route("site.test/about", r -> page("About", "<p>about us</p>"))
                .route("site.test/find", r -> page("Results", "<p>results</p>"))
                .route("site.test/comment", r -> page("Thanks", "<p>comment posted</p>"))
                .route("site.test/profile", r -> page("Profile", "<p>saved</p>"))
                .route("site.test/items/1", r -> page("Item", "<p>updated</p>"))
                .route("site.test/admin/process", r -> page("Processed", "<p>processed</p>"));
    }

    private static List<String> nonGets(FixtureSite site) {
        return site.requests().stream()
                .filter(r -> !"GET".equals(r.method))
                .map(FixtureSite.Request::toString)
                .collect(Collectors.toList());
    }

    private static Map<String, Evidence.SkippedAction> skipped(Crawler c) {
        return c.getEvidence().getSkippedActions().stream()
                .collect(Collectors.toMap(s -> s.method() + " " + s.url(), s -> s, (a, b) -> a));
    }

    private CrawlConfig.Builder policy(ActionPolicy.Mode mode, String... allowlist) {
        return config().actionPolicy(ActionPolicy.of(mode, List.of(allowlist)));
    }

    @Test
    void theDefaultCrawlSendsChanges() {
        // The control for the read-only test: the same site, default policy, posts every change.
        FixtureSite site = site();
        crawl(site, HOST + "/", config());
        assertThat(site.count("POST http://site.test/comment"), greaterThanOrEqualTo(1L));
        assertThat(site.count("POST http://site.test/profile"), greaterThanOrEqualTo(1L));
        assertThat(site.count("POST http://site.test/items/1"), greaterThanOrEqualTo(1L));
        assertThat(site.count("POST http://site.test/admin/process"), greaterThanOrEqualTo(1L));
    }

    @Test
    void aReadOnlyCrawlSendsNoChangeButEveryRead() {
        FixtureSite site = site();
        Crawler c = crawl(site, HOST + "/", policy(ActionPolicy.Mode.READ_ONLY));
        assertThat(nonGets(site), is(empty()));
        assertThat(site.count("GET http://site.test/about"), is(1L));
        assertThat(site.count("GET http://site.test/find"), is(1L));
        Map<String, Evidence.SkippedAction> skipped = skipped(c);
        for (String target :
                List.of(
                        "http://site.test/comment",
                        "http://site.test/profile",
                        "http://site.test/items/1",
                        "http://site.test/admin/process")) {
            Evidence.SkippedAction a = skipped.get("POST " + target);
            assertThat(target, a.riskClass(), is("CHANGE"));
            assertThat(target, a.reason(), startsWith("read-only crawl ("));
        }
        assertThat(c.getFormsSubmitted(), is(0));
    }

    @Test
    void theChangeAllowlistLimitsWhereChangesGoNotReads() {
        FixtureSite site = site();
        Crawler c =
                crawl(
                        site,
                        HOST + "/",
                        policy(
                                ActionPolicy.Mode.READ_AND_CHANGE,
                                "http://site\\.test/comment",
                                "http://site\\.test/items/\\d+"));
        assertThat(site.count("POST http://site.test/comment"), greaterThanOrEqualTo(1L));
        assertThat(site.count("POST http://site.test/items/1"), greaterThanOrEqualTo(1L));
        assertThat(site.count("POST http://site.test/profile"), is(0L));
        assertThat(site.count("POST http://site.test/admin/process"), is(0L));
        assertThat(site.count("GET http://site.test/about"), is(1L));
        assertThat(site.count("GET http://site.test/find"), is(1L));
        Map<String, Evidence.SkippedAction> skipped = skipped(c);
        assertThat(
                skipped.get("POST http://site.test/profile").reason(),
                startsWith("not on the change allowlist ("));
        assertThat(
                skipped.get("POST http://site.test/admin/process").reason(),
                startsWith("not on the change allowlist ("));
    }

    @Test
    void anAllowlistPatternMustMatchTheWholeUrl() {
        // Like ZAP's exclusions: "/comment" alone matches no URL, so nothing is posted.
        FixtureSite site = site();
        crawl(site, HOST + "/", policy(ActionPolicy.Mode.READ_AND_CHANGE, "/comment"));
        assertThat(nonGets(site), is(empty()));
        crawl(site, HOST + "/", policy(ActionPolicy.Mode.READ_AND_CHANGE, ".*/COMMENT"));
        assertThat(nonGets(site), is(List.of("POST site.test/comment")));
    }

    @Test
    void theNeverSentClassesStayNeverSentWhateverTheAllowlist() {
        // An allowlist widens nothing: a sign-out or a delete that matches it is still skipped.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                "<a href=\"/logout\">Log out</a>"
                                                        + "<form method=\"post\" action=\"/delete\"><button>Delete</button></form>"
                                                        + "<form method=\"post\" action=\"/note\"><input name=\"n\"><button>Add</button></form>"))
                        .route("site.test/note", r -> page("Note", "<p>ok</p>"));
        Crawler c = crawl(site, HOST + "/", policy(ActionPolicy.Mode.READ_AND_CHANGE, ".*"));
        assertThat(site.count("GET http://site.test/logout"), is(0L));
        assertThat(site.count("POST http://site.test/delete"), is(0L));
        assertThat(site.count("POST http://site.test/note"), greaterThanOrEqualTo(1L));
        Map<String, Evidence.SkippedAction> skipped = skipped(c);
        assertThat(skipped.get("GET http://site.test/logout").riskClass(), is("END_SESSION"));
        assertThat(skipped.get("POST http://site.test/delete").riskClass(), is("DESTRUCTIVE"));
    }

    @Test
    void aReadOnlySignedInCrawlSendsNoChangeAfterLosingItsSession() {
        // A lost session makes the crawl redo what it sent since the last check, forms from a
        // fresh page: the fresh form is classified again under the same policy.
        FixtureSite site = site();
        TestIdentity alice = new TestIdentity("alice", site);
        site.expireSessionsAfter("alice", 3);
        crawl(site, HOST + "/", policy(ActionPolicy.Mode.READ_ONLY), alice);
        assertThat(nonGets(site), is(empty()));
    }

    @Test
    void verdictsCarryWhetherThePolicyLetsThemThrough() {
        RiskClassifier readOnly =
                new RiskClassifier(ActionPolicy.of(ActionPolicy.Mode.READ_ONLY, List.of()));
        RiskClassifier.Verdict read = readOnly.classifyLink("GET", url(HOST + "/a"), "A", "");
        assertThat(read.riskClass(), is(RiskClass.READ));
        assertThat(read.allowed(), is(true));
        RiskClassifier.Verdict post = readOnly.classifyLink("POST", url(HOST + "/a"), "", "");
        assertThat(post.riskClass(), is(RiskClass.CHANGE));
        assertThat(post.allowed(), is(false));
        assertThat(post.reason(), is("read-only crawl (method POST)"));
        RiskClassifier.Verdict out = readOnly.classifyLink("GET", url(HOST + "/logout"), "", "");
        assertThat(out.riskClass(), is(RiskClass.END_SESSION));
        assertThat(out.allowed(), is(false));
        assertThat(out.reason(), is("ends the session: logout"));
        assertThat(
                new RiskClassifier().classifyLink("POST", url(HOST + "/a"), "", "").allowed(),
                is(true));
    }

    @Test
    void policiesAreBuiltStrictly() {
        assertThat(
                ActionPolicy.of(ActionPolicy.Mode.READ_AND_CHANGE, List.of(" ", "")),
                sameInstance(ActionPolicy.DEFAULT));
        assertThat(ActionPolicy.Mode.of(" READONLY "), is(ActionPolicy.Mode.READ_ONLY));
        assertThat(ActionPolicy.Mode.of("readAndChange"), is(ActionPolicy.Mode.READ_AND_CHANGE));
        assertThrows(IllegalArgumentException.class, () -> ActionPolicy.Mode.of("write"));
        IllegalArgumentException bad =
                assertThrows(
                        IllegalArgumentException.class,
                        () -> ActionPolicy.of(ActionPolicy.Mode.READ_AND_CHANGE, List.of("a(")));
        assertThat(bad.getMessage(), is("Not a valid regular expression: a("));
        List<String> many = new ArrayList<>();
        for (int i = 0; i <= ActionPolicy.MAX_PATTERNS; i++) {
            many.add("x" + i);
        }
        assertThrows(
                IllegalArgumentException.class,
                () -> ActionPolicy.of(ActionPolicy.Mode.READ_AND_CHANGE, many));
        assertThat(
                ActionPolicy.splitPatterns(" a,b \r\n\n c|d \n"), containsInAnyOrder("a,b", "c|d"));
        assertThat(ActionPolicy.splitPatterns(null), is(empty()));
        ActionPolicy p =
                ActionPolicy.of(ActionPolicy.Mode.READ_AND_CHANGE, List.of("http://site\\.test/a"));
        // Only allowed changes are ever refused by the policy.
        assertThat(p.refusal(RiskClass.READ, url(HOST + "/b")), is(nullValue()));
        assertThat(p.refusal(RiskClass.DESTRUCTIVE, url(HOST + "/b")), is(nullValue()));
        assertThat(p.refusal(RiskClass.CHANGE, url(HOST + "/a")), is(nullValue()));
        assertThat(
                p.refusal(RiskClass.CHANGE, url(HOST + "/b")), is("not on the change allowlist"));
        assertThat(p.toString(), is("readAndChange changeAllowlist=1"));
    }
}
