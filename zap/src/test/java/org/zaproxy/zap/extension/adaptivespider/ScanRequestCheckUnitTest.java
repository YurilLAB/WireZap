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
import static org.hamcrest.Matchers.nullValue;

import java.util.List;
import java.util.Locale;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.extension.adaptivespider.crawl.CrawlConfig;
import org.zaproxy.zap.users.User;
import org.zaproxy.zap.utils.I18N;

/** Requests the extension refuses to start, and limits every caller gets. */
class ScanRequestCheckUnitTest {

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

    private static ScanRequest request(boolean guest, User... users) {
        return new ScanRequest(
                "http://site.test/", null, List.of(users), guest, 0, 0, -1, null, 0, null);
    }

    @Test
    void forcedUserModeRefusesAnyCrawl() {
        // ID3: with Forced User Mode on, ZAP would send the guest's requests as alice, and the
        // users' too (the crawl applies a user's session itself, without a requesting user).
        assertThat(
                ExtensionAdaptiveSpider.check(request(true), "alice"),
                containsString("Forced User Mode"));
        assertThat(
                ExtensionAdaptiveSpider.check(request(false, new User(1, "bob")), "alice"),
                containsString("Forced User Mode"));
        assertThat(ExtensionAdaptiveSpider.check(request(true), null), is(nullValue()));
    }

    @Test
    void duplicateUsersAndAUserNamedGuestAreRefused() {
        // ID4: identities are keyed by name in the evidence.
        assertThat(
                ExtensionAdaptiveSpider.check(
                        request(true, new User(1, "bob"), new User(1, "Bob")), null),
                containsString("listed twice"));
        assertThat(
                ExtensionAdaptiveSpider.check(request(false, new User(1, "guest")), null),
                containsString("guest"));
        assertThat(
                ExtensionAdaptiveSpider.check(
                        request(true, new User(1, "bob"), new User(1, "carol")), null),
                is(nullValue()));
    }

    @Test
    void noIdentityIsRefusedInsteadOfFallingBackToTheGuest() {
        assertThat(
                ExtensionAdaptiveSpider.check(request(false), null),
                containsString("at least one identity"));
    }

    @Test
    void limitsAreClampedWhateverTheCallerPassed() {
        CrawlConfig c =
                CrawlConfig.builder()
                        .threadsPerHost(500)
                        .maxDepth(1_000_000)
                        .maxRequests(Integer.MAX_VALUE)
                        .maxDurationMillis(Long.MAX_VALUE)
                        .build();
        assertThat(c.getThreadsPerHost(), is(CrawlConfig.MAX_THREADS_PER_HOST));
        assertThat(c.getMaxDepth(), is(CrawlConfig.MAX_DEPTH));
        assertThat(c.getMaxRequests(), is(CrawlConfig.MAX_REQUESTS));
        assertThat(c.getMaxDurationMillis(), is(CrawlConfig.MAX_DURATION_MINUTES * 60_000L));
        assertThat(CrawlConfig.builder().threadsPerHost(0).build().getThreadsPerHost(), is(1));
        AdaptiveSpiderParam p = new AdaptiveSpiderParam();
        assertThat(p.toConfig(Integer.MAX_VALUE, 0, -1, 99).getThreadsPerHost(), is(8));
    }
}
