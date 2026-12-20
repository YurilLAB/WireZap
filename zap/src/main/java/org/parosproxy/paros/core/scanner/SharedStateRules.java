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
package org.parosproxy.paros.core.scanner;

import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.function.BooleanSupplier;

/**
 * Keeps apart the scans of bundled scan rules that share state that is not safe for concurrent use.
 *
 * <p>Two groups of rules in the bundled add-ons share such state:
 *
 * <ul>
 *   <li><b>Sources and sinks</b> (commonlib's {@code SourceSinkUtils}): the persistent XSS prime
 *       (40016) and spider (40017) rules write plain hash maps and an unsynchronised counter, which
 *       the persistent XSS (40014) and SSTI (90035) rules read. Concurrent writes lose entries or
 *       give two parameters the same marker, so stored XSS is missed at random.
 *   <li><b>Out-of-band payloads</b> (the OAST add-on's database): rules that register a callback
 *       payload insert it in a transaction that HSQLDB fails with a serialization failure when
 *       another insert, or the lookup of a callback, runs at the same time. The payload is then
 *       never stored, or the callback never matched, and SSRF, blind XXE and the like are missed at
 *       random.
 * </ul>
 *
 * <p>A rule that writes a group's state scans one message at a time, across every scan thread and
 * host; rules that only read it scan together, but never while a writer does. Rules outside the
 * groups are not affected.
 */
final class SharedStateRules {

    private static final ReentrantReadWriteLock SOURCE_SINK = new ReentrantReadWriteLock(true);
    private static final ReentrantReadWriteLock OUT_OF_BAND = new ReentrantReadWriteLock(true);

    private static final Map<Integer, Lock> LOCKS =
            Map.ofEntries(
                    // commonlib SourceSinkUtils: writers, then readers.
                    Map.entry(40016, SOURCE_SINK.writeLock()),
                    Map.entry(40017, SOURCE_SINK.writeLock()),
                    Map.entry(40014, SOURCE_SINK.readLock()),
                    Map.entry(90035, SOURCE_SINK.readLock()),
                    // Rules that register OAST payloads.
                    Map.entry(40031, OUT_OF_BAND.writeLock()),
                    Map.entry(40043, OUT_OF_BAND.writeLock()),
                    Map.entry(40046, OUT_OF_BAND.writeLock()),
                    Map.entry(40047, OUT_OF_BAND.writeLock()),
                    Map.entry(90023, OUT_OF_BAND.writeLock()),
                    Map.entry(90036, OUT_OF_BAND.writeLock()));

    private static final long POLL_MILLIS = 100;

    private SharedStateRules() {}

    /**
     * The lock a rule's scan holds, or {@code null} if the rule shares no unsafe state.
     *
     * @param pluginId the rule's ID.
     */
    static Lock lockFor(int pluginId) {
        return LOCKS.get(pluginId);
    }

    /**
     * Runs the scan while holding the rule's lock, if it has one.
     *
     * <p>While it waits for the lock it checks {@code stopped}, so a stopped scan does not wait for
     * others to finish; the scan is then not run.
     *
     * @param pluginId the rule's ID.
     * @param stopped tells whether the scan was stopped.
     * @param scan the scan of one message.
     * @return {@code true} if the scan ran, {@code false} if it was stopped first.
     */
    static boolean run(int pluginId, BooleanSupplier stopped, Runnable scan) {
        Lock lock = lockFor(pluginId);
        if (lock == null) {
            scan.run();
            return true;
        }
        try {
            while (!lock.tryLock(POLL_MILLIS, TimeUnit.MILLISECONDS)) {
                if (stopped.getAsBoolean()) {
                    return false;
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
        try {
            if (stopped.getAsBoolean()) {
                return false;
            }
            scan.run();
            return true;
        } finally {
            lock.unlock();
        }
    }
}
