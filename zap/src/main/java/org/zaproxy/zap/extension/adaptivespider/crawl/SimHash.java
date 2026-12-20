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

import java.nio.charset.StandardCharsets;
import java.util.Collection;

/** 64-bit simhash (Charikar; Manku et al. 2007) over a set of string features. */
final class SimHash {

    private SimHash() {}

    static long of(Collection<String> features) {
        int[] v = new int[64];
        for (String f : features) {
            long h = hash64(f);
            for (int i = 0; i < 64; i++) {
                v[i] += ((h >>> i) & 1L) == 1L ? 1 : -1;
            }
        }
        long result = 0;
        for (int i = 0; i < 64; i++) {
            if (v[i] > 0) {
                result |= 1L << i;
            }
        }
        return result;
    }

    /** FNV-1a 64 followed by the splitmix64 finaliser, so every bit depends on every byte. */
    static long hash64(String s) {
        long h = 0xcbf29ce484222325L;
        for (byte b : s.getBytes(StandardCharsets.UTF_8)) {
            h ^= (b & 0xff);
            h *= 0x100000001b3L;
        }
        h ^= h >>> 30;
        h *= 0xbf58476d1ce4e5b9L;
        h ^= h >>> 27;
        h *= 0x94d049bb133111ebL;
        h ^= h >>> 31;
        return h;
    }
}
