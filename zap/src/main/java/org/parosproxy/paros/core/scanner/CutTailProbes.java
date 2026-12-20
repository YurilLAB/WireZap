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

import java.io.IOException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.utils.Stats;

/**
 * WireZap: decides, once per host scan, whether the application drops or replaces the last
 * character of a value before it writes the value in its answer (see {@link VariantCutTails}).
 *
 * <p>Almost no parameter is read that way, so the verdict must cost nothing for the others. It is
 * reached in two steps:
 *
 * <ol>
 *   <li>the answer already recorded for the request shows the parameter's value without its last
 *       character, and does not show the whole value. This reads only what the scan has, so it
 *       sends nothing; a value shorter than {@value #MIN_LENGTH} characters is not judged (its
 *       start is too short to mean anything);
 *   <li>then one request with a random token as the value: the token comes back without its last
 *       character, and not whole.
 * </ol>
 *
 * <p>The rules that scan the same message share the verdicts; the probe is sent by the first rule
 * that asks. A probe that cannot be sent counts as passed: the first step is rarely met, and then
 * the probe only saves requests.
 */
final class CutTailProbes {

    /** The shortest value the first step judges. */
    static final int MIN_LENGTH = 4;

    /** The statistic of values probed. */
    static final String STATS_PROBED = "stats.wirezap.ascan.cutTails.probed";

    /** The statistic of values whose probe showed a cut tail, and so are attacked. */
    static final String STATS_ATTACKED = "stats.wirezap.ascan.cutTails.attacked";

    /** Sends the scanned message with the parameter's value replaced, and returns it answered. */
    @FunctionalInterface
    interface Sender {
        HttpMessage send(String value) throws IOException;
    }

    private final ConcurrentHashMap<String, FutureTask<Boolean>> verdicts =
            new ConcurrentHashMap<>();

    /**
     * Tells whether the recorded answer shows the value without its last character and not whole.
     *
     * @param value the parameter's value in the scanned request, might be {@code null}.
     * @param original the scanned request with its answer.
     * @return {@code true} if a probe is worth sending.
     */
    static boolean mayBeCut(String value, HttpMessage original) {
        if (value == null || value.length() < MIN_LENGTH || original == null) {
            return false;
        }
        return showsCut(original, value);
    }

    /**
     * Tells whether the application cuts the value's tail, probing it if no rule did yet.
     *
     * @param key the message and parameter, the same for every rule.
     * @param sender sends the probe.
     * @return {@code true} to attack the value with a character added at its end.
     */
    boolean isCut(String key, Sender sender) {
        FutureTask<Boolean> task = new FutureTask<>(() -> probe(sender));
        FutureTask<Boolean> verdict = verdicts.putIfAbsent(ParameterNameProbes.digest(key), task);
        if (verdict == null) {
            verdict = task;
            verdict.run();
        }
        try {
            return verdict.get();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return true;
        } catch (ExecutionException e) {
            return true;
        }
    }

    static boolean probe(Sender sender) throws IOException {
        Stats.incCounter(STATS_PROBED);
        String token = token();
        boolean cut = showsCut(sender.send(token), token);
        if (cut) {
            Stats.incCounter(STATS_ATTACKED);
        }
        return cut;
    }

    /**
     * A random token that ends in a digit: an application that replaces the last character with a
     * letter, as some do, then never gives the token back whole by chance.
     */
    static String token() {
        String token = ParameterNameProbes.token();
        return token.substring(0, token.length() - 1) + '7';
    }

    private static boolean showsCut(HttpMessage answer, String value) {
        String header = answer.getResponseHeader().toString();
        String body = answer.getResponseBody().toString();
        String cut = value.substring(0, value.length() - 1);
        return (header.contains(cut) || body.contains(cut))
                && !header.contains(value)
                && !body.contains(value);
    }
}
