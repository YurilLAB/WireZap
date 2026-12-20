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
package org.zaproxy.zap.extension.ascan;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import org.apache.commons.text.StringEscapeUtils;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.AbstractAppParamPlugin;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.core.scanner.Plugin.AlertThreshold;
import org.parosproxy.paros.core.scanner.Plugin.AttackStrength;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.model.Tech;
import org.zaproxy.zap.model.TechSet;

/**
 * WireZap: path traversal that shows only whether a file exists.
 *
 * <p>The path traversal rule looks for the content of a file it names ({@code /etc/passwd}). An
 * application that opens the named file and says only whether it was there (a download page that
 * answers "no such report", an upload that refuses an existing name) shows none of it, and yet an
 * attacker can walk the server's files one name at a time. This rule compares what the application
 * answers for a file that every system has with what it answers for three names that no system has:
 *
 * <ol>
 *   <li>{@code A}: the file, behind a traversal ({@code ../../etc/passwd}, {@code /etc/passwd});
 *   <li>{@code B}: the same path with two letters of its folder changed ({@code eqk/passwd});
 *   <li>{@code C}: the same file after a directory that does not exist ({@code qzkvw/etc/passwd});
 *   <li>{@code D}: the file's path with its parts the other way round ({@code passwd/etc}).
 * </ol>
 *
 * <p>The four are of one length and one shape, so an application that answers by the value's length
 * or form answers them alike. {@code A} and {@code C} both end in the file's name, so a filter that
 * knows the name treats them alike, and {@code A} and {@code D} are made of the same words, so a
 * search that finds pages about them does too. The rule reports the parameter when {@code B},
 * {@code C} and {@code D} get one answer and {@code A}, asked twice, gets another both times. Each
 * answer is compared without the value it was asked with, which many pages repeat.
 *
 * <p>None of the three names that are not there can be made to be: each is in a folder that does
 * not exist, with letters drawn anew for every check. A parameter that names a file to write would
 * otherwise create the name it was asked for, and every later check would find it.
 *
 * <p>An answer that shows the file's content is left to the path traversal rule.
 */
public class FileExistenceScanRule extends AbstractAppParamPlugin {

    /** The rule's ID, the first of WireZap's own. */
    public static final int ID = 300001;

    private static final String MESSAGE_PREFIX = "wirezap.ascan.fileexistence.";

    /** A path part that names where the path already is, as long as {@link #ghost()}. */
    static final String FILLER = "./././";

    private static final String UP = "../../../../../../../../";
    private static final String UP_BACKSLASH = "..\\..\\..\\..\\..\\..\\..\\..\\";

    private static final SecureRandom RANDOM = new SecureRandom();

    /** What a page that shows the file itself holds: the path traversal rule's finding. */
    private static final Pattern PASSWD_CONTENT = Pattern.compile("root:[^:\\n]*:0:0:");

    private static final Pattern WIN_INI_CONTENT =
            Pattern.compile("(?i)\\[fonts\\]|\\[extensions\\]|for 16-bit app support");

    private static final int EVIDENCE_LENGTH = 120;

    /**
     * A file every system of a kind has, with its parts the other way round, of the same length.
     */
    record KnownFile(String path, String reversed, Pattern content) {

        /**
         * The path with the last two letters of its folder changed to others, drawn anew each time:
         * a name of the same length in a folder that does not exist.
         */
        String absent() {
            int slash = path.indexOf('/');
            String letters = path.substring(slash - 2, slash);
            String others;
            do {
                others = "" + letter() + letter();
            } while (others.equalsIgnoreCase(letters));
            return path.substring(0, slash - 2) + others + path.substring(slash);
        }
    }

    static final KnownFile PASSWD = new KnownFile("etc/passwd", "passwd/etc", PASSWD_CONTENT);
    static final KnownFile HOSTS = new KnownFile("etc/hosts", "hosts/etc", null);
    static final KnownFile WIN_INI =
            new KnownFile("Windows/win.ini", "win.ini/Windows", WIN_INI_CONTENT);
    static final KnownFile SYSTEM_INI =
            new KnownFile("Windows/system.ini", "system.ini/Windows", null);

    /** A known file behind a way to reach it from wherever the application looks. */
    record Target(String prefix, KnownFile file, KnownFile second) {}

    @Override
    public int getId() {
        return ID;
    }

    @Override
    public String getName() {
        return Constant.messages.getString(MESSAGE_PREFIX + "name");
    }

    @Override
    public String getDescription() {
        return Constant.messages.getString(MESSAGE_PREFIX + "desc");
    }

    @Override
    public int getCategory() {
        return Category.SERVER;
    }

    @Override
    public String getSolution() {
        return Constant.messages.getString(MESSAGE_PREFIX + "soln");
    }

    @Override
    public String getReference() {
        return Constant.messages.getString(MESSAGE_PREFIX + "refs");
    }

    @Override
    public int getRisk() {
        return Alert.RISK_MEDIUM;
    }

    @Override
    public int getCweId() {
        return 22;
    }

    @Override
    public int getWascId() {
        return 33;
    }

    @Override
    public Map<String, String> getAlertTags() {
        return Map.of(
                "CWE-22",
                "https://cwe.mitre.org/data/definitions/22.html",
                "OWASP_2021_A01",
                "https://owasp.org/Top10/A01_2021-Broken_Access_Control/");
    }

    @Override
    public void init() {
        // Nothing to prepare.
    }

    @Override
    public boolean targets(TechSet technologies) {
        return technologies.includes(Tech.Linux)
                || technologies.includes(Tech.MacOS)
                || technologies.includes(Tech.Windows);
    }

    /**
     * The targets for a strength: a scan at low strength asks for one file from one place, a
     * stronger one from more.
     */
    static List<Target> targets(AttackStrength strength, boolean unix, boolean windows) {
        List<Target> targets = new ArrayList<>();
        boolean more = strength != AttackStrength.LOW;
        boolean most = strength == AttackStrength.HIGH || strength == AttackStrength.INSANE;
        if (unix) {
            targets.add(new Target(UP, PASSWD, HOSTS));
            if (more) {
                targets.add(new Target("/", PASSWD, HOSTS));
            }
        }
        if (windows) {
            if (more || !unix) {
                targets.add(new Target(UP, WIN_INI, SYSTEM_INI));
            }
            if (most) {
                targets.add(new Target("c:/", WIN_INI, SYSTEM_INI));
                targets.add(new Target(UP_BACKSLASH, WIN_INI, SYSTEM_INI));
            }
        }
        if (unix && most) {
            targets.add(new Target("file:///", PASSWD, HOSTS));
        }
        return targets;
    }

    @Override
    public void scan(HttpMessage msg, String param, String value) {
        boolean unix = inScope(Tech.Linux) || inScope(Tech.MacOS);
        boolean windows = inScope(Tech.Windows);
        try {
            for (Target target : targets(getAttackStrength(), unix, windows)) {
                if (isStop()) {
                    return;
                }
                if (check(param, target)) {
                    return;
                }
            }
        } catch (IOException e) {
            getLogger()
                    .debug(
                            "Could not ask {} for a known file through {}: {}",
                            msg.getRequestHeader().getURI(),
                            param,
                            e.getMessage());
        }
    }

    /**
     * Asks for the target's file and for the three names next to it.
     *
     * @return {@code true} if the parameter was reported or shows the file itself, so that no other
     *     target needs asking.
     */
    private boolean check(String param, Target target) throws IOException {
        String ghost = ghost();
        Probe there = probe(param, target.prefix() + FILLER + target.file().path());
        if (target.file().content() != null
                && target.file()
                        .content()
                        .matcher(StringEscapeUtils.unescapeHtml4(there.body()))
                        .find()) {
            // The page shows the file (as it is, or written as HTML): the path traversal rule
            // reports that, with the content.
            return true;
        }
        Probe changed = probe(param, target.prefix() + FILLER + target.file().absent());
        if (there.sameAnswer(changed)) {
            return false;
        }
        Probe behindGhost = probe(param, target.prefix() + ghost + target.file().path());
        if (!changed.sameAnswer(behindGhost)) {
            // The two names that are not there get two answers: the answer follows the value's
            // text (a filter that knows the file's name, a page that shows the value some other
            // way), not what is on the disk.
            return false;
        }
        Probe reversed = probe(param, target.prefix() + FILLER + target.file().reversed());
        if (!changed.sameAnswer(reversed)) {
            // The same words in another order get the file's answer: a search found them.
            return false;
        }
        Probe again = probe(param, there.attack());
        if (!there.sameAnswer(again) || again.sameAnswer(changed)) {
            // The page changes by itself.
            return false;
        }
        if (getAlertThreshold() == AlertThreshold.HIGH && !secondFile(param, target)) {
            return false;
        }
        newAlert()
                .setConfidence(Alert.CONFIDENCE_MEDIUM)
                .setAttack(there.attack())
                .setEvidence(
                        there.stripped().equals(changed.stripped())
                                ? there.message().getResponseHeader().getPrimeHeader()
                                : difference(there.stripped(), changed.stripped()))
                .setOtherInfo(
                        Constant.messages.getString(
                                MESSAGE_PREFIX + "otherinfo",
                                there.attack(),
                                changed.attack(),
                                behindGhost.attack()))
                .setMessage(there.message())
                .raise();
        return true;
    }

    /** At a high threshold a second file of the same system must give the same sign. */
    private boolean secondFile(String param, Target target) throws IOException {
        Probe there = probe(param, target.prefix() + FILLER + target.second().path());
        Probe changed = probe(param, target.prefix() + FILLER + target.second().absent());
        return !there.sameAnswer(changed);
    }

    private Probe probe(String param, String attack) throws IOException {
        HttpMessage message = getNewMsg();
        setParameter(message, param, attack);
        sendAndReceive(message, false);
        return new Probe(
                attack,
                message,
                message.getResponseHeader().getStatusCode(),
                message.getResponseBody().toString(),
                withoutValue(message.getResponseBody().toString(), attack));
    }

    /** An answer, and what is left of it once the value it was asked with is taken out. */
    record Probe(String attack, HttpMessage message, int status, String body, String stripped) {

        boolean sameAnswer(Probe other) {
            return status == other.status && stripped.equals(other.stripped);
        }
    }

    /** A directory that is not there: random letters, as long as {@link #FILLER}. */
    static String ghost() {
        StringBuilder name = new StringBuilder(FILLER.length());
        while (name.length() < FILLER.length() - 1) {
            name.append(letter());
        }
        return name.append('/').toString();
    }

    private static char letter() {
        return (char) ('a' + RANDOM.nextInt(26));
    }

    /**
     * Takes the value out of a page that repeats it: as it was sent, as a form or a URL would carry
     * it, and as HTML writes it (the page is compared with its character references undone).
     */
    static String withoutValue(String body, String value) {
        String plain = StringEscapeUtils.unescapeHtml4(body);
        String formEncoded = URLEncoder.encode(value, StandardCharsets.UTF_8);
        String stripped = plain.replace(value, "");
        if (!formEncoded.equals(value)) {
            stripped =
                    stripped.replace(formEncoded, "").replace(formEncoded.replace("+", "%20"), "");
        }
        return stripped;
    }

    /** The first part of the page for the file that the page for the changed name does not have. */
    static String difference(String there, String changed) {
        int start = 0;
        int most = Math.min(there.length(), changed.length());
        while (start < most && there.charAt(start) == changed.charAt(start)) {
            start++;
        }
        // Back to the start of the word or line the difference is in.
        int from = start;
        while (from > 0 && start - from < 40 && there.charAt(from - 1) >= ' ') {
            from--;
        }
        int to = Math.min(there.length(), from + EVIDENCE_LENGTH);
        int line = there.indexOf('\n', start);
        if (line >= 0 && line < to) {
            to = line;
        }
        return there.substring(from, to).strip();
    }
}
