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
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.links;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.page;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.status;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/**
 * A crawl that starts from the session: the URLs other spiders put in the Sites tree are offered to
 * each identity after its own crawl, and go through what a link on a page goes through.
 */
class AdaptiveSpiderSessionUrlsUnitTest extends CrawlTestBase {

    /**
     * Home links to /about only. /hidden (which links to /hidden/more) and the action URLs are only
     * known to the session, as if another spider had found them.
     */
    private static FixtureSite site() {
        return new FixtureSite()
                .route("site.test/", r -> page("Home", links("/about")))
                .route("site.test/about", r -> page("About", "<p>We sell things.</p>"))
                .route("site.test/hidden", r -> page("Hidden", links("/hidden/more")))
                .route("site.test/hidden/more", r -> page("More", "<p>Deeper.</p>"))
                .route(
                        "site.test/members",
                        r ->
                                r.guest()
                                        ? status(403, "<p>Members only</p>")
                                        : page("Members", "<p>Welcome " + r.user + "</p>"));
    }

    private static final List<String> SESSION =
            List.of(
                    HOST + "/hidden",
                    HOST + "/about",
                    HOST + "/members",
                    HOST + "/logout",
                    HOST + "/items/5/delete",
                    "http://elsewhere.test/page");

    @Test
    void urlsTheIdentityDidNotFindAreFetchedOnceAndCrawledFrom() {
        FixtureSite site = site();
        Crawler c = crawl(site, HOST + "/", config().sessionSeeds(SESSION));
        // The session's page, and what it links to, are fetched once each.
        assertThat(site.count("GET http://site.test/hidden"), is(2L)); // /hidden and /hidden/more
        assertThat(site.count("GET http://site.test/hidden/more"), is(1L));
        // A page the identity found itself is not fetched again.
        assertThat(site.count("GET http://site.test/about"), is(1L));
        Map<String, String> sources =
                nodes(c, "guest").stream()
                        .filter(Evidence.Node::verified)
                        .collect(
                                Collectors.toMap(
                                        Evidence.Node::url, Evidence.Node::source, (a, b) -> a));
        assertThat(sources.get(HOST + "/hidden"), is(Lead.SOURCE_SESSION));
        assertThat(sources.get(HOST + "/hidden/more"), is(Lead.SOURCE_LINK));
        assertThat(sources.get(HOST + "/about"), is(Lead.SOURCE_LINK));
        Map<String, Object> stats = c.getSessionStats();
        assertThat(stats.get("urls"), is(6));
        assertThat(stats.get("leftOut"), is(0));
        // /hidden and /members became leads; the rest were found already, refused or out of scope.
        assertThat(stats.get("leads"), is(2));
        assertThat(stats.get("notQueued"), is(4));
    }

    @Test
    void urlsTheCrawlWouldNotSendAreRecordedAndNeverSentWhoeverFetchedThemBefore() {
        FixtureSite site = site();
        Crawler c = crawl(site, HOST + "/", config().sessionSeeds(SESSION));
        assertThat(site.count("GET http://site.test/logout"), is(0L));
        assertThat(site.count("GET http://site.test/items"), is(0L));
        assertThat(site.count("GET http://elsewhere.test"), is(0L));
        Map<String, String> skipped =
                c.getEvidence().getSkippedActions().stream()
                        .collect(
                                Collectors.toMap(
                                        s -> s.method() + " " + s.url(),
                                        Evidence.SkippedAction::riskClass,
                                        (a, b) -> a));
        assertThat(skipped.get("GET " + HOST + "/logout"), is("END_SESSION"));
        assertThat(skipped.get("GET " + HOST + "/items/5/delete"), is("DESTRUCTIVE"));
    }

    @Test
    void readOnlyRefusesASessionUrlThatMayChangeSomething() {
        FixtureSite site = site().route("site.test/settings", r -> page("Saved", "<p>ok</p>"));
        crawl(
                site,
                HOST + "/",
                config().actionPolicy(ActionPolicy.DEFAULT)
                        .sessionSeeds(
                                List.of(
                                        HOST + "/settings?_wpnonce=a1b2c3d4e5&dark=on",
                                        HOST + "/hidden")));
        assertThat(site.count("GET http://site.test/settings"), is(0L));
        assertThat(site.count("GET http://site.test/hidden"), is(2L));
    }

    @Test
    void everyIdentityChecksTheSessionUrlsAsItself() {
        FixtureSite site = site();
        Crawler c =
                crawl(
                        site,
                        HOST + "/",
                        config().sessionSeeds(SESSION),
                        Identity.guest(),
                        new TestIdentity("customer", site));
        List<String> members =
                site.arrivals().stream()
                        .filter(a -> a.equals("GET http://site.test/members"))
                        .collect(Collectors.toList());
        // Once as the guest, once as the customer (the access matrix may add its own checks).
        assertThat(members.size() >= 2, is(true));
        assertThat(verifiedUrls(c, "customer"), hasItem(HOST + "/members"));
        assertThat(verifiedUrls(c, "customer"), hasItem(HOST + "/hidden/more"));
    }

    @Test
    void theIdentitysOwnCrawlIsTheSameWithOrWithoutTheSession() {
        FixtureSite without = site();
        crawl(without, HOST + "/", config());
        FixtureSite with = site();
        crawl(with, HOST + "/", config().sessionSeeds(SESSION));
        List<String> before = without.arrivals();
        // The session's URLs come after everything the identity found itself, in the same order.
        assertThat(with.arrivals().subList(0, before.size()), is(before));
        assertThat(with.arrivals().size() > before.size(), is(true));
    }

    @Test
    void urlsAlreadyFoundGiveExactlyTheSameRequests() {
        FixtureSite without = site();
        crawl(without, HOST + "/", config());
        FixtureSite with = site();
        Crawler c =
                crawl(
                        with,
                        HOST + "/",
                        config().sessionSeeds(List.of(HOST + "/", HOST + "/about#team")));
        assertThat(with.arrivals(), is(without.arrivals()));
        assertThat(c.getSessionStats().get("leads"), is(0));
    }

    @Test
    void anIdentityWithNoBudgetLeftRecordsTheSessionUrlsAsAGap() {
        FixtureSite site = site();
        Crawler c = crawl(site, HOST + "/", config().maxRequests(2).sessionSeeds(SESSION));
        assertThat(site.count("GET http://site.test/hidden"), is(0L));
        assertThat(
                c.getEvidence().getGaps().stream().map(Evidence.Gap::reason).toList(),
                hasItem(containsString("session: 6 URLs other spiders found not checked")));
    }

    @Test
    void urlsOverTheCapAreLeftOutAndRecorded() {
        List<String> many = new ArrayList<>();
        for (int i = 0; i < CrawlConfig.MAX_SESSION_SEEDS + 3; i++) {
            many.add(HOST + "/p/" + i);
        }
        CrawlConfig config = CrawlConfig.builder().sessionSeeds(many).build();
        assertThat(config.getSessionSeeds().size(), is(CrawlConfig.MAX_SESSION_SEEDS));
        assertThat(config.getSessionSeedsLeftOut(), is(3));
        assertThat(config.getSessionSeeds().get(0), is(HOST + "/p/0"));
        FixtureSite site = site();
        Crawler c =
                crawl(
                        site,
                        HOST + "/",
                        config().maxRequests(20).sessionSeeds(many),
                        Identity.guest());
        assertThat(c.getSessionStats().get("leftOut"), is(3));
        // All of them become leads: a page's cap on the leads it queues does not apply to the
        // session.
        assertThat(c.getSessionStats().get("leads"), is(CrawlConfig.MAX_SESSION_SEEDS));
        assertThat(
                c.getEvidence().getGaps().stream().map(Evidence.Gap::reason).toList(),
                hasItem(containsString("session: 3 URLs other spiders found not offered (cap")));
    }

    @Test
    void anIdentityOutOfItsOwnShareRecordsTheSessionUrlsAsAGapWhileTheCrawlGoesOn() {
        FixtureSite site = site();
        // Three requests for two identities and the access matrix: one each. The crawl goes on
        // after the guest's share is spent, so only the identity's own budget stops the offer.
        Crawler c =
                crawl(
                        site,
                        HOST + "/",
                        config().maxRequests(3).sessionSeeds(SESSION),
                        Identity.guest(),
                        new TestIdentity("customer", site));
        assertThat(site.count("GET http://site.test/hidden"), is(0L));
        assertThat(c.getSessionStats().get("leads"), is(0));
        List<String> gaps =
                c.getEvidence().getGaps().stream()
                        .filter(g -> g.reason().startsWith("session: 6 URLs"))
                        .map(Evidence.Gap::identity)
                        .toList();
        assertThat(gaps, hasItem("guest"));
        assertThat(gaps, hasItem("customer"));
    }

    @Test
    void aUrlTheCrawlRefusedWhereItFoundItStaysRefusedFromTheSession() {
        // /items/7/tidy names no action, but the page asks for confirmation before following it:
        // without the page around it the session's copy of the URL would look like a read.
        FixtureSite site =
                site().route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                links("/about")
                                                        + "<a href=\"/items/7/tidy\" onclick=\"return"
                                                        + " confirm('Sure?')\">Tidy</a>"))
                        .route("site.test/items/7/tidy", r -> page("Tidied", "<p>gone</p>"));
        Crawler c =
                crawl(
                        site,
                        HOST + "/",
                        config().sessionSeeds(List.of(HOST + "/items/7/tidy", HOST + "/hidden")),
                        Identity.guest(),
                        new TestIdentity("customer", site));
        assertThat(site.count("GET http://site.test/items/7/tidy"), is(0L));
        // The session's URLs were offered: each identity reached /hidden from them.
        assertThat(verifiedUrls(c, "guest"), hasItem(HOST + "/hidden"));
        assertThat(verifiedUrls(c, "customer"), hasItem(HOST + "/hidden"));
        assertThat(
                c.getEvidence().getSkippedActions().stream()
                        .filter(s -> s.url().equals(HOST + "/items/7/tidy"))
                        .map(s -> s.identity() + " " + s.riskClass())
                        .toList(),
                // Recorded once for each identity, where it saw the page around it.
                is(List.of("guest DESTRUCTIVE", "customer DESTRUCTIVE")));
    }

    @Test
    void aSessionUrlWhosePathEndsInAnActionIsRefusedWithoutThePageAroundIt() {
        FixtureSite site =
                site().route("site.test/items/7/archive", r -> page("Archived", "<p>ok</p>"))
                        .route("site.test/comments/12/approve", r -> page("Done", "<p>ok</p>"));
        Crawler c =
                crawl(
                        site,
                        HOST + "/",
                        config().sessionSeeds(
                                        List.of(
                                                HOST + "/items/7/archive",
                                                HOST + "/comments/12/approve",
                                                HOST + "/hidden")));
        assertThat(site.count("GET http://site.test/items"), is(0L));
        assertThat(site.count("GET http://site.test/comments"), is(0L));
        assertThat(site.count("GET http://site.test/hidden"), is(2L));
        Map<String, String> skipped =
                c.getEvidence().getSkippedActions().stream()
                        .collect(
                                Collectors.toMap(
                                        Evidence.SkippedAction::url,
                                        Evidence.SkippedAction::reason,
                                        (a, b) -> a));
        assertThat(
                skipped.get(HOST + "/items/7/archive"),
                containsString("found without the page around it"));
        assertThat(
                skipped.get(HOST + "/comments/12/approve"),
                containsString("found without the page around it"));
    }

    @Test
    void aUrlTheIdentityFetchedThroughALinkIsNeitherJudgedAgainNorRecordedAsRefused() {
        // /empty names an action, but the identity met it as a link to a blank page and fetched it:
        // the session's copy must not turn it into a refused action after it was sent.
        FixtureSite site =
                site().route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                links("/about")
                                                        + "<a href=\"/empty\">Blank page</a>"))
                        .route("site.test/empty", r -> page("Blank", "<p></p>"));
        Crawler c = crawl(site, HOST + "/", config().sessionSeeds(List.of(HOST + "/empty")));
        assertThat(site.count("GET http://site.test/empty"), is(1L));
        assertThat(
                c.getEvidence().getSkippedActions().stream()
                        .map(Evidence.SkippedAction::url)
                        .toList(),
                not(hasItem(HOST + "/empty")));
        assertThat(c.getSessionStats().get("leads"), is(0));
    }

    @Test
    void theSessionVerdictJudgesAPathEndingInAnActionAsThatAction() throws Exception {
        RiskClassifier classifier = new RiskClassifier();
        Canonicalizer canonicalizer = new Canonicalizer();
        assertThat(
                classifier
                        .classifySessionUrl(canonicalizer.canonicalize(HOST + "/items/7/archive"))
                        .riskClass(),
                is(RiskClass.DESTRUCTIVE));
        assertThat(
                classifier
                        .classifySessionUrl(canonicalizer.canonicalize(HOST + "/posts/approve/"))
                        .riskClass(),
                is(RiskClass.DESTRUCTIVE));
        // Clearing the cart changes the cart; it destroys nothing.
        assertThat(
                classifier
                        .classifySessionUrl(canonicalizer.canonicalize(HOST + "/cart/clear"))
                        .riskClass(),
                is(RiskClass.CHANGE));
        // A verb earlier in the path, or none, is judged as a link is.
        assertThat(
                classifier
                        .classifySessionUrl(canonicalizer.canonicalize(HOST + "/archive/2026"))
                        .riskClass(),
                is(RiskClass.READ));
        assertThat(
                classifier
                        .classifySessionUrl(canonicalizer.canonicalize(HOST + "/about"))
                        .riskClass(),
                is(RiskClass.READ));
        assertThat(
                classifier.classifySessionUrl(canonicalizer.canonicalize(HOST + "/")).riskClass(),
                is(RiskClass.READ));
        // What a link refuses, the session refuses too.
        assertThat(
                classifier
                        .classifySessionUrl(canonicalizer.canonicalize(HOST + "/logout"))
                        .allowed(),
                is(false));
    }

    @Test
    void aSessionUrlIsCheckedForASoft404EvenAsTheFirstPageOfItsDirectory() {
        // Another spider followed the links of a soft-404 page to /gone/related: the first page
        // the crawl sees under /gone/, which a link on a page would not get a probe for.
        FixtureSite site =
                site().notFound(
                                r ->
                                        page(
                                                "Sorry",
                                                "<p>The page " + r.path + " was not found.</p>"));
        Crawler c = crawl(site, HOST + "/", config().sessionSeeds(List.of(HOST + "/gone/related")));
        assertThat(verifiedUrls(c, "guest"), not(hasItem(HOST + "/gone/related")));
        assertThat(
                nodes(c, "guest").stream()
                        .filter(n -> n.url().equals(HOST + "/gone/related"))
                        .map(Evidence.Node::reason)
                        .toList(),
                hasItem("soft-404"));
    }

    @Test
    void withoutSessionUrlsThereAreNoSessionStats() {
        Crawler c = crawl(site(), HOST + "/", config());
        assertThat(c.getSessionStats().isEmpty(), is(true));
        assertThat(
                c.getEvidence().getGaps().stream().map(Evidence.Gap::reason).toList(),
                not(hasItem(containsString("session:"))));
    }
}
