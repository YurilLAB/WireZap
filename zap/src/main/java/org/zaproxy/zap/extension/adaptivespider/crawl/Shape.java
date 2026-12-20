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
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Collection;
import java.util.Set;
import java.util.TreeSet;

/**
 * The page-shape fingerprint: an exact id over the sorted feature set and a simhash for
 * near-duplicates, plus a simhash of the text used only by the soft-404 check.
 */
public final class Shape {

    private final String id;
    private final long simhash;
    private final long textSimhash;
    private final int textTokens;
    private final int statusClass;

    Shape(Collection<String> features, long textSimhash, int textTokens, int statusClass) {
        // The feature set is only needed for the id and simhash; it is not kept.
        Set<String> sorted = new TreeSet<>(features);
        this.id = exactId(sorted);
        this.simhash = SimHash.of(sorted);
        this.textSimhash = textSimhash;
        this.textTokens = textTokens;
        this.statusClass = statusClass;
    }

    /**
     * The shape of an answer that is not a page (not found, denied, an error, a redirect, a soft
     * 404): every answer with the same outcome has the same shape.
     */
    static Shape ofOutcome(String outcome, int status) {
        return new Shape(java.util.List.of("outcome:" + outcome), 0, 0, status / 100);
    }

    /** 16 hex digits identifying the exact feature set. */
    public String getId() {
        return id;
    }

    public long getSimhash() {
        return simhash;
    }

    public long getTextSimhash() {
        return textSimhash;
    }

    public int getTextTokens() {
        return textTokens;
    }

    /** The status code divided by 100 (2 for 2xx). */
    public int getStatusClass() {
        return statusClass;
    }

    /** Same id, or simhash within the threshold (only meaningful inside one template). */
    public boolean isNearDuplicate(Shape other, int threshold) {
        if (id.equals(other.id)) {
            return true;
        }
        if (statusClass != other.statusClass) {
            return false;
        }
        return Long.bitCount(simhash ^ other.simhash) <= threshold;
    }

    private static String exactId(Set<String> features) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            for (String f : features) {
                md.update(f.getBytes(StandardCharsets.UTF_8));
                md.update((byte) 0);
            }
            byte[] d = md.digest();
            StringBuilder sb = new StringBuilder(16);
            for (int i = 0; i < 8; i++) {
                sb.append(String.format("%02x", d[i]));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public String toString() {
        return id;
    }
}
