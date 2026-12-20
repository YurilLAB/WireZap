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

import java.util.function.Supplier;

/**
 * The time one fuzz input may take. The inputs are a few kilobytes at most, so an input that takes
 * longer than this is a slow path (a backtracking pattern, a quadratic scan) a page or a site can
 * drive, not a slow machine.
 */
public final class FuzzBudget {

    /** The time one input may take, in milliseconds. */
    public static final long MILLIS = Long.getLong("wirezap.fuzz.budgetMillis", 2000);

    private FuzzBudget() {}

    /** Runs the action and fails if it took longer than the budget. */
    public static <T> T within(String what, Supplier<T> action) {
        long start = System.nanoTime();
        T result = action.get();
        long took = (System.nanoTime() - start) / 1_000_000;
        if (took > MILLIS) {
            throw new AssertionError(
                    what + " took " + took + " ms, over the " + MILLIS + " ms budget");
        }
        return result;
    }

    /** Runs the action and fails if it took longer than the budget. */
    public static void run(String what, Runnable action) {
        within(
                what,
                () -> {
                    action.run();
                    return null;
                });
    }
}
