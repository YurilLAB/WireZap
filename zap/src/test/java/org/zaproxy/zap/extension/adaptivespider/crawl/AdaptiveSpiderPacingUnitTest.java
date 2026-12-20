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
import static org.hamcrest.Matchers.closeTo;
import static org.hamcrest.Matchers.everyItem;
import static org.hamcrest.Matchers.greaterThan;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.lessThan;
import static org.hamcrest.Matchers.lessThanOrEqualTo;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.links;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.page;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.status;

import java.util.ArrayList;
import java.util.List;
import org.apache.commons.httpclient.URI;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;

/**
 * The pace after a 429: judged by the rate before the request went out, once per overload, and only
 * once the host has served the crawl. The first case is the lab run of 13 December 2026, where a
 * 429 handled three seconds late, after a probe had waited out its Retry-After, held the host to
 * 0.8 requests a second for four minutes.
 */
class AdaptiveSpiderPacingUnitTest extends CrawlTestBase {

    private static Crawler.HostGate servedGate() {
        Crawler.HostGate g = new Crawler.HostGate();
        g.served = true;
        return g;
    }

    @Test
    void theCrawlerJudgesA429ByWhenItsOwnRequestWentOut() throws Exception {
        clock = new FakeClock();
        Crawler c =
                newCrawler(
                        new FixtureSite(),
                        HOST + "/",
                        config(),
                        ScopePolicy.origin(url(HOST + "/")),
                        7L);
        HttpMessage limited = null;
        for (int i = 0; i < 20; i++) {
            HttpMessage msg = new HttpMessage(new URI(HOST + "/hour/" + i, true));
            c.noteSent(msg);
            if (i == 7) {
                limited = msg;
            }
        }
        // Its answer is handled 30 s later, after a long Retry-After elsewhere: the 20 requests
        // sent with it are the rate that met the limit, not the empty second before now.
        clock.sleep(30_000);
        Crawler.HostGate g = c.gate(url(HOST + "/"));
        HttpMessage refused = new HttpMessage(new URI(HOST + "/hour/0", true));
        refused.setResponseHeader("HTTP/1.1 429 Too Many Requests\r\n\r\n");
        c.noteAnswer(refused);
        assertThat(g.served, is(false));
        HttpMessage answered = new HttpMessage(new URI(HOST + "/hour/1", true));
        answered.setResponseHeader("HTTP/1.1 200 OK\r\n\r\n");
        c.noteAnswer(answered);
        assertThat(g.served, is(true));
        c.slowDown(g, limited);
        assertThat(g.ceiling, closeTo(16.0, 0.001));
    }

    @Test
    void aLimitMetBeforeTheHostServedTheCrawlIsWaitedOutButDoesNotPaceIt() {
        // CI, 13 December 2026: the Traditional Spider left the site refusing every request for a
        // few seconds. The Adaptive Spider's first three requests were refused before the site had
        // served it anything; they read as the rate that met the limit, and the host was paced at
        // 1.6 requests a second for the whole crawl.
        Crawler.HostGate g = new Crawler.HostGate();
        g.noteSent(2_020);
        g.noteSent(2_024);
        assertThat(g.slowDown(2_030, 2_020), is(false));
        g.noteSent(3_040);
        assertThat(g.slowDown(3_045, 3_040), is(false));
        assertThat(g.rate, is(0.0));
        assertThat(g.ceiling, is(0.0));
        // Served, then limited: the crawl's own rate met the limit.
        g.served = true;
        for (int i = 0; i < 40; i++) {
            g.noteSent(4_000 + i * 20);
        }
        assertThat(g.slowDown(4_800, 4_780), is(true));
        assertThat(g.ceiling, closeTo(32.0, 0.001));
    }

    @Test
    void aHostStillLimitedWhenTheCrawlBeginsIsWaitedOutAndThenCrawledUnpaced() {
        clock = new FakeClock();
        FakeClock time = clock;
        long blockedUntil = time.millis() + 3_000;
        String[] pages = new String[30];
        for (int i = 0; i < pages.length; i++) {
            pages[i] = "/p/x" + (char) ('a' + i / 26) + (char) ('a' + i % 26);
        }
        List<Long> refusedAt = new ArrayList<>();
        FixtureSite site = new FixtureSite();
        site.prefix(
                "site.test/",
                r -> {
                    if (time.millis() < blockedUntil) {
                        synchronized (refusedAt) {
                            refusedAt.add(time.millis());
                        }
                        FixtureSite.Response t = status(429, "busy");
                        t.headers.put("Retry-After", "3");
                        return t;
                    }
                    return r.path.equals("/")
                            ? page("Home", links(pages))
                            : page("P", "<p>" + new StringBuilder(r.path).reverse() + "</p>");
                });
        Crawler c = crawl(site, HOST + "/", config().threadsPerHost(2));
        for (String p : pages) {
            assertThat(p, site.count("GET http://site.test" + p), is(1L));
        }
        // Waited out: nothing sent again inside the Retry-After of the first refusal.
        assertThat(refusedAt.size(), lessThanOrEqualTo(3));
        assertThat(refusedAt, everyItem(lessThan(refusedAt.get(0) + 1_000)));
        Crawler.HostGate g = c.gate(url(HOST + "/"));
        assertThat(g.served, is(true));
        assertThat(g.rate, is(0.0));
    }

    @Test
    void aLimitHandledAfterAWaitIsJudgedByTheRateBeforeItsRequestWentOut() {
        Crawler.HostGate g = servedGate();
        // 100 requests in a fifth of a second, then the request that met the limit and a probe.
        for (int i = 0; i < 100; i++) {
            g.noteSent(45_500 + i * 2);
        }
        g.noteSent(46_090);
        g.noteSent(46_095);
        // The probe's 429 is handled first: the host slows down from the burst's rate.
        assertThat(g.slowDown(46_100, 46_095), is(true));
        double ceiling = g.ceiling;
        assertThat(ceiling, greaterThan(50.0));
        // The probe waits out the Retry-After and is sent again, alone; only then is the 429 to
        // the first request handled. It met the same overload: nothing changes.
        g.noteSent(49_100);
        assertThat(g.slowDown(49_100, 46_090), is(false));
        assertThat(g.ceiling, is(ceiling));
        // A few seconds on, the host is paced far above one request a second.
        assertThat(g.currentRate(60_000), greaterThan(40.0));
    }

    @Test
    void aLimitMetAfterAQuietSpellIsJudgedByTheBusiestSecondBeforeIt() {
        Crawler.HostGate g = servedGate();
        for (int i = 0; i < 40; i++) {
            g.noteSent(10_000 + i * 20);
        }
        // Three quiet seconds (a slow page), then one request that meets the limit.
        g.noteSent(13_000);
        assertThat(g.slowDown(13_050, 13_000), is(true));
        assertThat(g.ceiling, closeTo(32.0, 0.001));
        assertThat(g.rate, closeTo(20.0, 0.001));
    }

    @Test
    void aLimitMetByTheFirstRequestOfABurstIsJudgedByTheWholeBurst() {
        // The first request of a burst met the limit, and its 429 was handled after a wait
        // elsewhere. The sends before it alone read one a second; the burst it went out in is
        // the rate.
        Crawler.HostGate g = servedGate();
        for (int i = 0; i <= 10; i++) {
            g.noteSent(1_000 + i);
        }
        // Handled after a wait elsewhere: nothing was sent in the second before.
        assertThat(g.slowDown(5_000, 1_000), is(true));
        assertThat(g.ceiling, closeTo(8.8, 0.001));
    }

    @Test
    void theRateIsNeverJudgedLowerThanTheSecondBeforeThe429IsHandled() {
        // The earlier measure stays a floor: a burst after the request, before its answer is
        // handled, counts too.
        Crawler.HostGate g = servedGate();
        g.noteSent(1_000);
        for (int i = 0; i < 30; i++) {
            g.noteSent(2_200 + i * 20);
        }
        assertThat(g.slowDown(3_000, 1_000), is(true));
        assertThat(g.ceiling, closeTo(24.0, 0.001));
    }

    @Test
    void aStrictLimitStillSlowsTheHostEachTimeItIsMetAgain() {
        Crawler.HostGate g = servedGate();
        for (int i = 0; i < 20; i++) {
            g.noteSent(i * 50);
        }
        assertThat(g.slowDown(1_000, 950), is(true));
        assertThat(g.rate, closeTo(10.0, 0.001));
        // Sent after the slow-down and limited again: a new overload, the rate halves again.
        g.noteSent(4_000);
        assertThat(g.slowDown(4_100, 4_000), is(true));
        assertThat(g.rate, lessThan(6.5));
        // Ten seconds of paced sends at two a second, still limited: the ceiling follows them.
        for (long t = 12_000; t <= 16_000; t += 500) {
            g.noteSent(t);
        }
        assertThat(g.slowDown(16_100, 16_000), is(true));
        assertThat(g.ceiling, closeTo(1.6, 0.001));
    }

    @Test
    void theBusiestSecondCountsSendsWithinOneSecondAndTheHistoryIsBounded() {
        Crawler.HostGate g = servedGate();
        for (long t : new long[] {0, 100, 999, 1_000, 1_500, 1_998}) {
            g.noteSent(t);
        }
        assertThat(g.busiestSecond(0, 2_000), is(4));
        assertThat(g.busiestSecond(1_000, 2_000), is(3));
        for (int i = 0; i < Crawler.PACE_HISTORY_MAX + 50; i++) {
            g.noteSent(5_000);
        }
        assertThat(g.sent.size(), is(Crawler.PACE_HISTORY_MAX));
        g.noteSent(5_000 + Crawler.PACE_HISTORY_MILLIS + 1);
        assertThat(g.sent.size(), is(1));
    }

    @Test
    void aLimitStillRunningAfterItsWaitSlowsTheHostWithoutPinningItBelowOneASecond() {
        Crawler.HostGate g = servedGate();
        // A burst meets the limit: the ceiling is 80% of its rate.
        for (int i = 0; i < 40; i++) {
            g.noteSent(10_000 + i * 20);
        }
        assertThat(g.slowDown(10_800, 10_780), is(true));
        assertThat(g.ceiling, closeTo(32.0, 0.001));
        // Its Retry-After (30 s) is waited out, and the request sent again alone is refused too:
        // the limit's window had not ended. The rate halves; the ceiling stays the burst's.
        g.noteSent(41_000);
        assertThat(g.slowDown(41_050, 41_000), is(true));
        assertThat(g.ceiling, closeTo(32.0, 0.001));
        assertThat(g.rate, closeTo(16.0, 0.001));
        // A minute on, the host is paced near the burst's ceiling, not at 0.8 a second.
        assertThat(g.currentRate(100_000), closeTo(32.0, 0.001));
        // A host whose first limit is met by a lone request is still capped by it.
        Crawler.HostGate slow = servedGate();
        slow.noteSent(5_000);
        assertThat(slow.slowDown(5_100, 5_000), is(true));
        assertThat(slow.ceiling, closeTo(0.8, 0.001));
    }
}
