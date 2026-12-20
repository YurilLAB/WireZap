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

/** Keeps every message the crawl sent (ZAP: the session history and the Sites tree). */
public interface MessageSink {

    /**
     * @return the history id, or -1 if it was not kept.
     */
    int persist(HttpMessage msg);

    /** A sink that keeps nothing. */
    MessageSink NONE = msg -> -1;
}
