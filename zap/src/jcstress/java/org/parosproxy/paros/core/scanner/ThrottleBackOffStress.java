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
package org.parosproxy.paros.core.scanner;

import static org.openjdk.jcstress.annotations.Expect.ACCEPTABLE;
import static org.openjdk.jcstress.annotations.Expect.FORBIDDEN;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.util.concurrent.atomic.AtomicInteger;
import org.apache.commons.httpclient.URI;
import org.openjdk.jcstress.annotations.Actor;
import org.openjdk.jcstress.annotations.Arbiter;
import org.openjdk.jcstress.annotations.Description;
import org.openjdk.jcstress.annotations.JCStressTest;
import org.openjdk.jcstress.annotations.Outcome;
import org.openjdk.jcstress.annotations.State;
import org.openjdk.jcstress.infra.results.IIII_Result;
import org.openjdk.jcstress.infra.results.III_Result;
import org.openjdk.jcstress.infra.results.JJ_Result;
import org.parosproxy.paros.network.HttpMessage;

/**
 * The state the active scan's threads share for one site ({@link ThrottleBackOff.Site}): the pace,
 * the holds and the decision to stop the scan of the host. Many rule threads use it at once.
 */
public final class ThrottleBackOffStress {

    private static final String HOST = "http://example.com:80";
    private static final long WALL = 1_800_000_000_000L;

    /** Read only: the back-off reads its address, never changes it. */
    private static final HttpMessage REQUEST;

    static {
        try {
            REQUEST = new HttpMessage(new URI("http://example.com/x", true));
        } catch (Exception e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    private ThrottleBackOffStress() {}

    @JCStressTest
    @Description("Two threads taking turns at a paced site get two turns, one pace apart.")
    @Outcome(id = "1000, 1020", expect = ACCEPTABLE, desc = "First and second turn.")
    @Outcome(id = "1020, 1000", expect = ACCEPTABLE, desc = "Second and first turn.")
    @Outcome(expect = FORBIDDEN, desc = "Two requests in one turn, or a turn skipped.")
    @State
    public static class TurnsAreUnique {
        // 50 requests a second: a turn every 20 ms. The clock stands still.
        private final ThrottleBackOff.Site site = new ThrottleBackOff.Site(() -> 1000L, 50);

        @Actor
        public void first(JJ_Result r) {
            r.r1 = site.reserve();
        }

        @Actor
        public void second(JJ_Result r) {
            r.r2 = site.reserve();
        }
    }

    @JCStressTest
    @Description(
            "Throttles from three routes at once make the limit cover the whole site, once: the"
                    + " last of them holds the site back.")
    @Outcome(id = "1, 0, 0, 1", expect = ACCEPTABLE, desc = "The first route's throttle was last.")
    @Outcome(id = "0, 1, 0, 1", expect = ACCEPTABLE, desc = "The second route's throttle was last.")
    @Outcome(id = "0, 0, 1, 1", expect = ACCEPTABLE, desc = "The third route's throttle was last.")
    @Outcome(expect = FORBIDDEN, desc = "The site limit was missed, or taken more than once.")
    @State
    public static class ThreeRoutesMakeTheSiteLimit {
        private final ThrottleBackOff.Site site = new ThrottleBackOff.Site(() -> 5000L, 0);
        private final ThrottleBackOff view =
                new ThrottleBackOff(site, HOST, 300, () -> WALL, millis -> {}, null);

        private int whole(String route) {
            return site.throttle(route, 5000L, 1000L, 300_000L).wholeSite() ? 1 : 0;
        }

        @Actor
        public void a(IIII_Result r) {
            r.r1 = whole("/a");
        }

        @Actor
        public void b(IIII_Result r) {
            r.r2 = whole("/b");
        }

        @Actor
        public void c(IIII_Result r) {
            r.r3 = whole("/c");
        }

        @Arbiter
        public void arbiter(IIII_Result r) {
            r.r4 = view.isWholeSite() ? 1 : 0;
        }
    }

    @JCStressTest
    @Description(
            "Two rule threads find the site asks for a longer wait than allowed: the scan of the"
                    + " host is stopped once, and neither thread sends.")
    @Outcome(id = "1, 1, 1", expect = ACCEPTABLE, desc = "Both stopped; the scan told once.")
    @Outcome(expect = FORBIDDEN, desc = "A thread sent early, or the scan was told twice or never.")
    @State
    public static class TheHostStopsOnce {
        private final AtomicInteger stops = new AtomicInteger();
        private final ThrottleBackOff view;

        public TheHostStopsOnce() {
            ThrottleBackOff.Site site = new ThrottleBackOff.Site(() -> 0L, 0);
            // The whole site held back 200 s; this scan accepts 100 s at most.
            for (String route : new String[] {"/a", "/b", "/c"}) {
                site.throttle(route, 0L, 200_000L, 300_000L);
            }
            view =
                    new ThrottleBackOff(
                            site,
                            HOST,
                            100,
                            () -> WALL,
                            millis -> {},
                            asked -> stops.incrementAndGet());
        }

        private int send() {
            try {
                view.await(REQUEST, () -> false, 1);
                return 0;
            } catch (InterruptedIOException e) {
                return 1;
            } catch (IOException e) {
                return 2;
            }
        }

        @Actor
        public void first(III_Result r) {
            r.r1 = send();
        }

        @Actor
        public void second(III_Result r) {
            r.r2 = send();
        }

        @Arbiter
        public void arbiter(III_Result r) {
            r.r3 = stops.get();
        }
    }
}
