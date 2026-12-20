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

import java.io.IOException;
import java.util.HashMap;
import java.util.Map;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpSender;

/** Sends one request as an identity, without following redirects. */
public interface Transport {

    void send(HttpMessage msg, Identity identity) throws IOException;

    /**
     * The production transport: one {@link HttpSender} per identity with the Adaptive Spider
     * initiator, its own cookie jar (no global state) and no redirect following. A ZAP user is not
     * set on the sender: the identity applies its session itself, so ZAP does not sign in again and
     * resend behind the crawl's back (every exchange sent is returned and persisted).
     */
    static Transport httpSender() {
        Map<String, HttpSender> senders = new HashMap<>();
        return (msg, identity) -> {
            HttpSender sender;
            synchronized (senders) {
                sender =
                        senders.computeIfAbsent(
                                identity.getName(),
                                k -> {
                                    HttpSender s =
                                            new HttpSender(HttpSender.ADAPTIVE_SPIDER_INITIATOR);
                                    s.setUseGlobalState(false);
                                    s.setUseCookies(!identity.managesCookies());
                                    s.setFollowRedirect(false);
                                    s.setMaxRetriesOnIOError(0);
                                    return s;
                                });
            }
            identity.prepare(msg);
            sender.sendAndReceive(msg, false);
            identity.received(msg);
        };
    }
}
