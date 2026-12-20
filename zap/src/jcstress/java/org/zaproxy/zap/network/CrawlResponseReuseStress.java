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
package org.zaproxy.zap.network;

import static org.openjdk.jcstress.annotations.Expect.ACCEPTABLE;
import static org.openjdk.jcstress.annotations.Expect.FORBIDDEN;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicLong;
import org.openjdk.jcstress.annotations.Actor;
import org.openjdk.jcstress.annotations.Arbiter;
import org.openjdk.jcstress.annotations.Description;
import org.openjdk.jcstress.annotations.JCStressTest;
import org.openjdk.jcstress.annotations.Outcome;
import org.openjdk.jcstress.annotations.State;
import org.openjdk.jcstress.infra.results.II_Result;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpSender;

/**
 * What {@link CrawlResponseReuse} promises about a response in flight: when something that can
 * change the target's state happens while a spider's request is on its way, its response is not
 * stored, whatever the order the two threads finish in.
 */
public final class CrawlResponseReuseStress {

    private static final int CLIENT = HttpSender.CLIENT_SPIDER_INITIATOR;
    private static final String PAGE = "http://museum.example/visit";
    private static final Object SESSION = new Object();

    private CrawlResponseReuseStress() {}

    static HttpMessage request(String method, String url) {
        try {
            return new HttpMessage(
                    new HttpRequestHeader(
                            method
                                    + " "
                                    + url
                                    + " HTTP/1.1\r\nHost: "
                                    + url.split("/")[2]
                                    + "\r\n\r\n"));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static void respond(HttpMessage msg, String body) {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        try {
            msg.setResponseHeader(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nCache-Control: max-age=60\r\n"
                            + "Content-Length: "
                            + bytes.length
                            + "\r\n\r\n");
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        msg.setResponseBody(bytes);
        msg.setResponseFromTargetHost(true);
    }

    /** A page request on its way: sent, with its answer received but not yet handed back. */
    abstract static class InFlight {
        final CrawlResponseReuse reuse =
                new CrawlResponseReuse(
                        new AtomicLong(1_765_000_000_000L)::get,
                        () -> 60,
                        () -> false,
                        () -> false,
                        () -> SESSION);
        final HttpMessage page = request("GET", PAGE);
        final CrawlResponseReuse.Request sent;

        InFlight() {
            sent = reuse.beforeSend(CLIENT, page, () -> true);
            if (sent == null) {
                throw new IllegalStateException("the page request is not one the spider reuses");
            }
            respond(page, "the page");
        }

        void complete() {
            reuse.afterSend(sent, page, CrawlResponseReuse.Response.of(page));
        }

        void result(II_Result r) {
            HttpMessage again = request("GET", PAGE);
            CrawlResponseReuse.Copy copy =
                    reuse.lookup(reuse.beforeSend(CLIENT, again, () -> true));
            r.r1 = copy != null && copy.answers(again) && copy.applyTo(again) ? 1 : 0;
            r.r2 = reuse.isConsistent() ? 1 : 0;
        }
    }

    @JCStressTest
    @Description("An unsafe request to the host while a page was in flight: the page is not kept.")
    @Outcome(id = "0, 1", expect = ACCEPTABLE, desc = "Not stored; the inventory is consistent.")
    @Outcome(expect = FORBIDDEN, desc = "A page from before the change was kept, or worse.")
    @State
    public static class UnsafeRequestWhileInFlight extends InFlight {
        @Actor
        public void completes() {
            complete();
        }

        @Actor
        public void changesTheHost() {
            reuse.beforeSend(
                    HttpSender.PROXY_INITIATOR,
                    request("POST", "http://museum.example/plan"),
                    () -> true);
        }

        @Arbiter
        public void arbiter(II_Result r) {
            result(r);
        }
    }

    @JCStressTest
    @Description("The session changed while a page was in flight: the page is not kept.")
    @Outcome(id = "0, 1", expect = ACCEPTABLE, desc = "Not stored; the inventory is consistent.")
    @Outcome(expect = FORBIDDEN, desc = "A page of the old session was kept, or worse.")
    @State
    public static class ClearedWhileInFlight extends InFlight {
        @Actor
        public void completes() {
            complete();
        }

        @Actor
        public void clears() {
            reuse.clear();
        }

        @Arbiter
        public void arbiter(II_Result r) {
            result(r);
        }
    }

    @JCStressTest
    @Description(
            "Control: an unsafe request to another host changes nothing here, so the page is kept"
                    + " whatever the order: the tests above do not pass because nothing is ever"
                    + " kept.")
    @Outcome(id = "1, 1", expect = ACCEPTABLE, desc = "Kept; the inventory is consistent.")
    @Outcome(expect = FORBIDDEN, desc = "Lost, or inconsistent.")
    @State
    public static class OtherHostChanged extends InFlight {
        @Actor
        public void completes() {
            complete();
        }

        @Actor
        public void changesAnotherHost() {
            reuse.beforeSend(
                    HttpSender.PROXY_INITIATOR,
                    request("POST", "http://collection.example/plan"),
                    () -> true);
        }

        @Arbiter
        public void arbiter(II_Result r) {
            result(r);
        }
    }
}
