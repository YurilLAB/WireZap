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
package org.zaproxy.zap.testutils;

import java.lang.management.ManagementFactory;
import java.lang.management.ThreadInfo;
import java.lang.management.ThreadMXBean;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;

/**
 * What the stress tests share: how many rounds, and how to fail with what the threads were doing.
 */
public final class Stress {

    private Stress() {}

    /** The rounds of a test: {@code -Pstress.rounds} multiplies the default. */
    public static int rounds(int base) {
        return base * Math.max(1, Integer.getInteger("wirezap.stress.rounds", 1));
    }

    /** Fails if any threads are deadlocked, with their stacks. */
    public static void assertNoDeadlock() {
        ThreadMXBean threads = ManagementFactory.getThreadMXBean();
        long[] ids = threads.findDeadlockedThreads();
        if (ids != null) {
            StringBuilder sb = new StringBuilder("Deadlocked threads:\n");
            for (ThreadInfo info : threads.getThreadInfo(ids, true, true)) {
                sb.append(info);
            }
            throw new AssertionError(sb.toString());
        }
    }

    /** Waits for the latch, or fails with every thread's stack (and any deadlock). */
    public static void await(CountDownLatch latch, long seconds, String what) {
        try {
            if (latch.await(seconds, TimeUnit.SECONDS)) {
                return;
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        assertNoDeadlock();
        throw new AssertionError(what + " did not happen in " + seconds + " s\n" + dump());
    }

    /** Waits until the condition holds, or fails with every thread's stack. */
    public static void awaitTrue(BooleanSupplier condition, long seconds, String what) {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(seconds);
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                assertNoDeadlock();
                throw new AssertionError(what + " did not happen in " + seconds + " s\n" + dump());
            }
            try {
                Thread.sleep(10);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new AssertionError("interrupted while waiting for " + what);
            }
        }
    }

    /** The live threads whose name starts with the prefix. */
    public static List<String> threadsNamed(String prefix) {
        List<String> names = new ArrayList<>();
        for (Thread t : Thread.getAllStackTraces().keySet()) {
            if (t.isAlive() && t.getName().startsWith(prefix)) {
                names.add(t.getName());
            }
        }
        return names;
    }

    /** Waits until no live thread's name starts with the prefix: a pool was shut down. */
    public static void awaitNoThreads(String prefix, long seconds) {
        awaitTrue(() -> threadsNamed(prefix).isEmpty(), seconds, "threads " + prefix + "* ending");
    }

    public static String dump() {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<Thread, StackTraceElement[]> e : Thread.getAllStackTraces().entrySet()) {
            sb.append('"').append(e.getKey().getName()).append("\" ").append(e.getKey().getState());
            sb.append('\n');
            for (StackTraceElement frame : e.getValue()) {
                sb.append("    at ").append(frame).append('\n');
            }
        }
        return sb.toString();
    }
}
