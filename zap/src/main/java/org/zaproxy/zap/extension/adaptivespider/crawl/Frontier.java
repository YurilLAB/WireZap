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

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Random;
import java.util.TreeSet;
import java.util.function.Predicate;

/**
 * The frontier of one identity (rule 7): urgent retries first, then READ before mutating actions,
 * then new templates, then shallower depth, then fewer query parameters, then what an earlier
 * identity left at a cap, then a tie-break drawn from the seeded random, then insertion order.
 * Novelty is checked again when a lead is taken, because templates fill up.
 */
final class Frontier {

    private static final Comparator<Lead> ORDER =
            Comparator.<Lead>comparingInt(l -> l.urgent ? 0 : 1)
                    .thenComparingInt(l -> l.isMutating() ? 1 : 0)
                    .thenComparingInt(l -> l.novel ? 0 : 1)
                    .thenComparingInt(l -> l.depth)
                    .thenComparingInt(l -> l.queryParams)
                    .thenComparingInt(l -> l.leftBefore ? 0 : 1)
                    .thenComparingLong(l -> l.tieBreak)
                    .thenComparingLong(l -> l.sequence);

    private final TreeSet<Lead> leads = new TreeSet<>(ORDER);

    /** The queued leads' keys, with how many leads hold each. */
    private final java.util.Map<String, Integer> keys = new java.util.HashMap<>();

    /** The queued leads' origins, with how many leads each has. */
    private final java.util.Map<String, Integer> origins = new java.util.HashMap<>();

    /** Leads taken out (for tests: a crawl must not take and put back the whole frontier). */
    int polls;

    private final Random random;
    private long sequence;

    Frontier(long seed) {
        this.random = new Random(seed);
    }

    void add(Lead lead, boolean novel) {
        lead.novel = novel;
        lead.tieBreak = random.nextLong();
        lead.sequence = sequence++;
        if (leads.add(lead)) {
            counted(lead);
        }
    }

    /** Puts back a lead taken earlier, keeping its tie-break. */
    void putBack(Lead lead) {
        lead.sequence = sequence++;
        if (leads.add(lead)) {
            counted(lead);
        }
    }

    private void counted(Lead lead) {
        keys.merge(lead.dedupKey(), 1, Integer::sum);
        origins.merge(lead.url.getOrigin(), 1, Integer::sum);
    }

    private void uncounted(Lead lead) {
        keys.computeIfPresent(lead.dedupKey(), (k, n) -> n > 1 ? n - 1 : null);
        origins.computeIfPresent(lead.url.getOrigin(), (k, n) -> n > 1 ? n - 1 : null);
    }

    /** Whether a lead with this key ({@link Lead#dedupKey()}) waits in the frontier. */
    boolean holds(String key) {
        return keys.containsKey(key);
    }

    /**
     * Takes the first lead, re-checking its novelty.
     *
     * @param isNovel whether the lead's template has no fetched instance yet.
     */
    Lead poll(Predicate<Lead> isNovel) {
        return poll(isNovel, java.util.Set.of());
    }

    /**
     * Takes the first lead whose origin is not one of {@code closedOrigins}, re-checking its
     * novelty. The leads of a closed origin (a host that may not get a request now) stay where they
     * are, untouched: none is taken out, re-checked and put back.
     *
     * @return the lead, or {@code null} if every lead left is of a closed origin.
     */
    Lead poll(Predicate<Lead> isNovel, java.util.Set<String> closedOrigins) {
        if (!closedOrigins.isEmpty() && closedOrigins.containsAll(origins.keySet())) {
            return null;
        }
        Lead current = leads.isEmpty() ? null : leads.first();
        while (current != null) {
            Lead next = leads.higher(current);
            if (closedOrigins.contains(current.url.getOrigin())) {
                current = next;
                continue;
            }
            leads.remove(current);
            polls++;
            boolean novel = isNovel.test(current);
            if (novel == current.novel) {
                uncounted(current);
                return current;
            }
            current.novel = novel;
            leads.add(current);
            // Every lead before the next one was of a closed origin: the lead re-ordered is the
            // first to look at again if it now sorts before the next.
            if (next != null && ORDER.compare(current, next) > 0) {
                current = next;
            }
        }
        return null;
    }

    Lead peek() {
        return leads.isEmpty() ? null : leads.first();
    }

    boolean isEmpty() {
        return leads.isEmpty();
    }

    int size() {
        return leads.size();
    }

    List<Lead> drain() {
        List<Lead> all = new ArrayList<>(leads);
        leads.clear();
        keys.clear();
        origins.clear();
        return all;
    }
}
