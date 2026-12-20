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

/** The risk classes of crawl actions (rule 6), from safest. */
public enum RiskClass {
    /** GET/HEAD links and GET forms. */
    READ(true, false),
    /** POST forms (and method-override PUT/PATCH). */
    CHANGE(true, true),
    /**
     * A sign-in form (one password field and a user field): never submitted by the crawl, the
     * identities sign in through ZAP's authentication and the guest has no credentials.
     */
    SIGN_IN(false, true),
    /** Logout, sign out, disconnect, exit: never sent. */
    END_SESSION(false, true),
    /** Delete, remove, destroy, drop, purge, unsubscribe, cancel account, reset: never sent. */
    DESTRUCTIVE(false, true),
    /**
     * Payments and commitments (pay, checkout, purchase, transfer, buy, subscribe, place order):
     * never sent.
     */
    PAYMENT(false, true),
    /** Forms that set or change credentials (change password or email, registration). */
    CHANGE_CREDENTIALS(false, true);

    private final boolean allowed;
    private final boolean mutating;

    RiskClass(boolean allowed, boolean mutating) {
        this.allowed = allowed;
        this.mutating = mutating;
    }

    /** Whether the crawl may send actions of this class (by default). */
    public boolean isAllowed() {
        return allowed;
    }

    /** Whether actions of this class may change server state. */
    public boolean isMutating() {
        return mutating;
    }
}
