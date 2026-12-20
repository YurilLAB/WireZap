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

import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.users.User;

/** Who a request is sent as: the guest, or a ZAP context user. */
public interface Identity {

    /** What the identity's own verification says about a response. */
    enum Verdict {
        SIGNED_IN,
        SIGNED_OUT,
        UNKNOWN
    }

    String GUEST_NAME = "guest";

    String getName();

    default boolean isGuest() {
        return false;
    }

    /** The ZAP user the sender authenticates as, or {@code null} (guest, tests). */
    default User getZapUser() {
        return null;
    }

    /** Adjusts a request before it is sent (for example sets the requesting user). */
    default void prepare(HttpMessage msg) {}

    /** Takes what the response sets (cookies) into the identity's session. */
    default void received(HttpMessage msg) {}

    /**
     * Whether the identity keeps its own cookies ({@link #prepare} and {@link #received}); the
     * transport then sends no cookie jar of its own.
     */
    default boolean managesCookies() {
        return false;
    }

    /**
     * ZAP's user verification for the response, if configured; otherwise {@link Verdict#UNKNOWN}.
     */
    default Verdict verify(HttpMessage msg) {
        return Verdict.UNKNOWN;
    }

    /**
     * Signs in again.
     *
     * @return {@code false} if the sign-in failed outright.
     */
    default boolean reauthenticate() {
        return true;
    }

    /**
     * Whether the identity is known not to be signed in (ZAP would sign in inside {@link
     * #prepare}): the crawl then signs in first and confirms it before sending.
     */
    default boolean needsSignIn() {
        return false;
    }

    /** The sign-ins {@link #prepare} made (ZAP signing in before a request), so far. */
    default int getSignIns() {
        return 0;
    }

    /** The guest: no session to lose. */
    static Identity guest() {
        return new Identity() {
            @Override
            public String getName() {
                return GUEST_NAME;
            }

            @Override
            public boolean isGuest() {
                return true;
            }
        };
    }
}
