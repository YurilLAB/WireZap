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
package org.zaproxy.zap.session;

import static org.openjdk.jcstress.annotations.Expect.ACCEPTABLE;
import static org.openjdk.jcstress.annotations.Expect.ACCEPTABLE_INTERESTING;
import static org.openjdk.jcstress.annotations.Expect.FORBIDDEN;

import org.apache.commons.httpclient.Cookie;
import org.apache.commons.httpclient.HttpState;
import org.openjdk.jcstress.annotations.Actor;
import org.openjdk.jcstress.annotations.Arbiter;
import org.openjdk.jcstress.annotations.Description;
import org.openjdk.jcstress.annotations.JCStressTest;
import org.openjdk.jcstress.annotations.Outcome;
import org.openjdk.jcstress.annotations.State;
import org.openjdk.jcstress.infra.results.II_Result;
import org.openjdk.jcstress.infra.results.I_Result;

/**
 * The guarantees {@link SessionHttpState} documents, under every interleaving: the HTTP sender
 * writes each thread's copy of the cookies back (clear, then one add for each cookie) while other
 * threads read and write theirs.
 */
public final class SessionHttpStateStress {

    private SessionHttpStateStress() {}

    static Cookie session(String value) {
        return new Cookie("site.test", "session", value, "/", null, false);
    }

    /** 0 if the session cookie is missing, 1 for v1, 2 for v2. */
    static int value(Cookie[] cookies) {
        for (Cookie c : cookies) {
            if ("session".equals(c.getName())) {
                return "v2".equals(c.getValue()) ? 2 : 1;
            }
        }
        return 0;
    }

    /** A send's write-back that changed nothing: the copy goes back as it was read. */
    static void writeBackUnchanged(HttpState state) {
        Cookie[] read = state.getCookies();
        state.clearCookies();
        for (Cookie c : read) {
            state.addCookie(c);
        }
        SessionHttpState.finishWriteBack();
    }

    /** A send whose answer set the session cookie to v2. */
    static void writeBackNewValue(HttpState state) {
        Cookie[] read = state.getCookies();
        state.clearCookies();
        for (Cookie c : read) {
            if (!"session".equals(c.getName())) {
                state.addCookie(c);
            }
        }
        state.addCookie(session("v2"));
        SessionHttpState.finishWriteBack();
    }

    @JCStressTest
    @Description("A write-back never makes the session cookie missing for another thread.")
    @Outcome(id = "1", expect = ACCEPTABLE, desc = "The other thread's request has the cookie.")
    @Outcome(expect = FORBIDDEN, desc = "A request went without the session cookie.")
    @State
    public static class NeverMissing {
        private final SessionHttpState state = new SessionHttpState();

        public NeverMissing() {
            state.addCookie(session("v1"));
        }

        @Actor
        public void writeBack() {
            writeBackUnchanged(state);
        }

        @Actor
        public void read(I_Result r) {
            r.r1 = value(state.getCookies());
            SessionHttpState.finishWriteBack();
        }
    }

    @JCStressTest
    @Description(
            "Control: on a plain HttpState another thread can see the cookies missing, which is"
                    + " what SessionHttpState prevents. Shows the test can see the race.")
    @Outcome(id = "1", expect = ACCEPTABLE, desc = "The other thread's request has the cookie.")
    @Outcome(id = "0", expect = ACCEPTABLE_INTERESTING, desc = "Plain HttpState: cookie missing.")
    @State
    public static class PlainStateLosesTheCookie {
        private final HttpState state = new HttpState();

        public PlainStateLosesTheCookie() {
            state.addCookie(session("v1"));
        }

        @Actor
        public void writeBack() {
            Cookie[] read = state.getCookies();
            state.clearCookies();
            for (Cookie c : read) {
                state.addCookie(c);
            }
        }

        @Actor
        public void read(I_Result r) {
            r.r1 = value(state.getCookies());
        }
    }

    @JCStressTest
    @Description("A write-back of an unchanged copy never puts an old value over a newer one.")
    @Outcome(id = "2", expect = ACCEPTABLE, desc = "The newer value is kept.")
    @Outcome(expect = FORBIDDEN, desc = "The old value came back, or the cookie was lost.")
    @State
    public static class NewerValueKept {
        private final SessionHttpState state = new SessionHttpState();

        public NewerValueKept() {
            state.addCookie(session("v1"));
        }

        @Actor
        public void unchanged() {
            writeBackUnchanged(state);
        }

        @Actor
        public void changed() {
            writeBackNewValue(state);
        }

        @Arbiter
        public void result(I_Result r) {
            r.r1 = value(state.getCookies());
            SessionHttpState.finishWriteBack();
        }
    }

    @JCStressTest
    @Description(
            "A cookie the answer deleted is removed only if nobody changed it since it was read.")
    @Outcome(
            id = "1, 2",
            expect = ACCEPTABLE,
            desc = "Deleted after reading v1; the newer v2 another thread set is kept.")
    @Outcome(id = "2, 0", expect = ACCEPTABLE, desc = "Read v2 and deleted it.")
    @Outcome(expect = FORBIDDEN, desc = "A newer value was deleted, or a deletion was lost.")
    @State
    public static class DeletionOnlyIfUnchanged {
        private final SessionHttpState state = new SessionHttpState();

        public DeletionOnlyIfUnchanged() {
            state.addCookie(session("v1"));
        }

        @Actor
        public void deletes(II_Result r) {
            Cookie[] read = state.getCookies();
            r.r1 = value(read);
            state.clearCookies();
            for (Cookie c : read) {
                if (!"session".equals(c.getName())) {
                    state.addCookie(c);
                }
            }
            SessionHttpState.finishWriteBack();
        }

        @Actor
        public void changes() {
            writeBackNewValue(state);
        }

        @Arbiter
        public void result(II_Result r) {
            r.r2 = value(state.getCookies());
            SessionHttpState.finishWriteBack();
        }
    }
}
