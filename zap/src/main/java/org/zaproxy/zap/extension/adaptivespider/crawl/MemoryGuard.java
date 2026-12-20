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

import java.lang.management.ManagementFactory;
import java.lang.management.MemoryPoolMXBean;
import java.lang.management.MemoryType;
import java.util.ArrayList;
import java.util.List;

/**
 * Tells crawls when the heap stays nearly full after a garbage collection: together they may hold
 * more than any one cap allows (each identity's frontier and seen set, several scans at once). Then
 * no crawl queues new leads until a collection frees memory again.
 */
final class MemoryGuard {

    /** The share of a heap pool still in use after a collection that counts as nearly full. */
    static final double THRESHOLD = 0.85;

    private static final List<MemoryPoolMXBean> POOLS = new ArrayList<>();

    /** For tests: {@code true} or {@code false} instead of the heap's state. */
    private static volatile Boolean forced;

    static {
        try {
            for (MemoryPoolMXBean pool : ManagementFactory.getMemoryPoolMXBeans()) {
                long max = pool.getUsage() == null ? -1 : pool.getUsage().getMax();
                if (pool.getType() == MemoryType.HEAP
                        && pool.isCollectionUsageThresholdSupported()
                        && max > 0) {
                    if (pool.getCollectionUsageThreshold() == 0) {
                        pool.setCollectionUsageThreshold((long) (max * THRESHOLD));
                    }
                    POOLS.add(pool);
                }
            }
        } catch (RuntimeException e) {
            // Without the pools' figures the caps alone bound the crawl.
        }
    }

    private MemoryGuard() {}

    /** Whether a heap pool was still nearly full after its last collection. */
    static boolean isLow() {
        Boolean f = forced;
        if (f != null) {
            return f;
        }
        for (MemoryPoolMXBean pool : POOLS) {
            try {
                if (pool.getCollectionUsageThreshold() > 0
                        && pool.isCollectionUsageThresholdExceeded()) {
                    return true;
                }
            } catch (RuntimeException e) {
                // A pool that cannot tell does not stop the crawl.
            }
        }
        return false;
    }

    /** For tests: {@code null} to read the heap again. */
    static void force(Boolean low) {
        forced = low;
    }
}
