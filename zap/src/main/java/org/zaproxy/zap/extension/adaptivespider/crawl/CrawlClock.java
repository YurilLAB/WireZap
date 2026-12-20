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

/** Time for the crawl; tests inject a fake one whose sleep advances time. */
public interface CrawlClock {

    long millis();

    void sleep(long millis) throws InterruptedException;

    /** The wall clock (epoch milliseconds), for HTTP dates such as Retry-After. */
    default long wallMillis() {
        return System.currentTimeMillis();
    }

    CrawlClock SYSTEM =
            new CrawlClock() {
                @Override
                public long millis() {
                    return System.nanoTime() / 1_000_000L;
                }

                @Override
                public void sleep(long millis) throws InterruptedException {
                    if (millis > 0) {
                        Thread.sleep(millis);
                    }
                }
            };
}
