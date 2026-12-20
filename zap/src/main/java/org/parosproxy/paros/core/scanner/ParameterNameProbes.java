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
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Locale;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.utils.Stats;

/**
 * WireZap: decides, once per host scan, whether the name of a query or body parameter is worth
 * attacking (see {@link VariantParameterNames}).
 *
 * <p>Most applications read a parameter by its name and treat any other name as a missing
 * parameter. Attacking such a name only meets the "missing parameter" path again, for every payload
 * of every rule, which would double the requests of the query and body parameters. So a name is
 * attacked only if one of these probes shows that the application reads it as data:
 *
 * <ol>
 *   <li>the parameter, renamed to a random token, brings the token back in the answer;
 *   <li>renamed to another random token, it gets another answer (status or body) than the first;
 *   <li>renamed to a third random token followed by characters that break SQL, shell, path and
 *       markup syntax ({@value #BREAKERS}), it gets another answer than the second.
 * </ol>
 *
 * <p>A page whose answers change by themselves (a nonce, a clock) passes the second probe, so its
 * names are attacked: the probes only ever save requests, they never hide a name that might matter.
 * A probe that cannot be sent counts as passed, for the same reason. The rules that scan the same
 * message share the verdicts; the probes are sent by the first rule that asks.
 */
final class ParameterNameProbes {

    /** The characters appended to the third probe's token. */
    static final String BREAKERS = "'\"<>;|`$(";

    /** The statistic of names probed. */
    static final String STATS_PROBED = "stats.wirezap.ascan.paramNames.probed";

    /** The statistic of names that passed a probe, and so are attacked. */
    static final String STATS_ATTACKED = "stats.wirezap.ascan.paramNames.attacked";

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final char[] TOKEN_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789".toCharArray();

    /** Sends the scanned message with the parameter's name replaced, and returns it answered. */
    @FunctionalInterface
    interface Sender {
        HttpMessage send(String name) throws IOException;
    }

    private final ConcurrentHashMap<String, FutureTask<Boolean>> verdicts =
            new ConcurrentHashMap<>();

    /**
     * Tells whether the name is worth attacking, probing it if no rule did yet.
     *
     * @param key the message and parameter, the same for every rule.
     * @param sender sends the probes.
     * @return {@code true} to attack the name.
     */
    boolean isWorthAttacking(String key, Sender sender) {
        FutureTask<Boolean> task = new FutureTask<>(() -> probe(sender));
        FutureTask<Boolean> verdict = verdicts.putIfAbsent(digest(key), task);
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

    /**
     * The key's SHA-256, so that a scan of many requests with large bodies keeps a few dozen bytes
     * for each verdict instead of the request.
     */
    static String digest(String key) {
        try {
            return HexFormat.of()
                    .formatHex(
                            MessageDigest.getInstance("SHA-256")
                                    .digest(key.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            // Every Java platform has SHA-256.
            throw new IllegalStateException(e);
        }
    }

    static boolean probe(Sender sender) throws IOException {
        Stats.incCounter(STATS_PROBED);
        boolean worth = probeAnswers(sender);
        if (worth) {
            Stats.incCounter(STATS_ATTACKED);
        }
        return worth;
    }

    private static boolean probeAnswers(Sender sender) throws IOException {
        String first = token();
        HttpMessage firstAnswer = sender.send(first);
        if (brings(firstAnswer, first)) {
            return true;
        }
        HttpMessage secondAnswer = sender.send(token());
        if (!sameAnswer(firstAnswer, secondAnswer)) {
            return true;
        }
        HttpMessage thirdAnswer = sender.send(token() + BREAKERS);
        return !sameAnswer(secondAnswer, thirdAnswer);
    }

    static String token() {
        char[] token = new char[10];
        token[0] = 'w';
        token[1] = 'z';
        for (int i = 2; i < token.length; i++) {
            token[i] = TOKEN_CHARS[RANDOM.nextInt(TOKEN_CHARS.length)];
        }
        return new String(token);
    }

    private static boolean brings(HttpMessage answer, String token) {
        return answer.getResponseHeader().toString().toLowerCase(Locale.ROOT).contains(token)
                || answer.getResponseBody().toString().toLowerCase(Locale.ROOT).contains(token);
    }

    private static boolean sameAnswer(HttpMessage one, HttpMessage other) {
        return one.getResponseHeader().getStatusCode() == other.getResponseHeader().getStatusCode()
                && Arrays.equals(
                        one.getResponseBody().getBytes(), other.getResponseBody().getBytes());
    }
}
