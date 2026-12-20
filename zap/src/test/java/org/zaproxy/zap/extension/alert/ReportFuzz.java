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
package org.zaproxy.zap.extension.alert;

import java.util.Locale;

/**
 * Settings shared by the seeded fuzz tests of the report review code.
 *
 * <p>Each test runs a small, fixed number of cases with a fixed seed, so a normal build stays fast
 * and repeatable. For a longer local campaign set an environment variable (or the system property
 * of the same name in lower case with dots, such as {@code wirezap.fuzz.iterations}) and rerun the
 * tests, because Gradle does not see a changed variable as a reason to run them again:
 *
 * <pre>
 * WIREZAP_FUZZ_ITERATIONS=200000 WIREZAP_FUZZ_SLOW_ITERATIONS=200 WIREZAP_FUZZ_SEED=7 \
 *     ./gradlew :zap:test --tests 'org.zaproxy.zap.extension.alert.*Fuzz*' --rerun
 * </pre>
 *
 * <ul>
 *   <li>{@code WIREZAP_FUZZ_ITERATIONS}: cases for the tests that run in memory.
 *   <li>{@code WIREZAP_FUZZ_SLOW_ITERATIONS}: cases for the tests that derive a recovery key, about
 *       a quarter of a second each, render a PDF or create a folder of files.
 *   <li>{@code WIREZAP_FUZZ_SEED}: added to each test's own seed, to explore other inputs.
 * </ul>
 *
 * A failure message names the seed and the case, so the case can be replayed.
 */
final class ReportFuzz {

    private ReportFuzz() {}

    /** The number of cases for a test that runs in memory. */
    static int iterations(int normal) {
        return setting("WIREZAP_FUZZ_ITERATIONS", normal);
    }

    /**
     * The number of cases for a test that derives a key, renders a PDF or writes files per case.
     */
    static int slowIterations(int normal) {
        return setting("WIREZAP_FUZZ_SLOW_ITERATIONS", normal);
    }

    /** A test's own seed plus the optional campaign seed. */
    static long seed(long seed) {
        return seed + setting("WIREZAP_FUZZ_SEED", 0);
    }

    private static int setting(String variable, int normal) {
        String value =
                System.getProperty(
                        variable.toLowerCase(Locale.ROOT).replace('_', '.'),
                        System.getenv(variable));
        if (value == null || value.isBlank()) {
            return normal;
        }
        return Integer.parseInt(value.strip());
    }
}
