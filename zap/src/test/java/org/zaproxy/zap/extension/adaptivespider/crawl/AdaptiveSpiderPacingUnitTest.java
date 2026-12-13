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
import static org.hamcrest.Matchers.closeTo;
import static org.hamcrest.Matchers.greaterThan;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.lessThan;

import org.apache.commons.httpclient.URI;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;

/**
 * The pace after a 429: judged by the rate before the request went out, once per overload. The
 * first case is the lab run of 13 December 2026, where a 429 handled three seconds late, after a
 * probe had waited out its Retry-After, held the host to 0.8 requests a second for four minutes.
 */
class AdaptiveSpiderPacingUnitTest extends CrawlTestBase {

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
        c.slowDown(g, limited);
        assertThat(g.ceiling, closeTo(16.0, 0.001));
    }

    @Test
    void aLimitHandledAfterAWaitIsJudgedByTheRateBeforeItsRequestWentOut() {
        Crawler.HostGate g = new Crawler.HostGate();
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
        Crawler.HostGate g = new Crawler.HostGate();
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
    void aStrictLimitStillSlowsTheHostEachTimeItIsMetAgain() {
        Crawler.HostGate g = new Crawler.HostGate();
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
        Crawler.HostGate g = new Crawler.HostGate();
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
}
