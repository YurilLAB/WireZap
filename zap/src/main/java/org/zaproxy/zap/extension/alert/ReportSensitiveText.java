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

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Points out text that commonly identifies a person or grants access, so the reviewer can decide
 * whether to redact it. Everything runs locally and in time linear in the report length. Nothing is
 * changed: a finding is only a suggestion.
 */
final class ReportSensitiveText {

    /** What a finding looks like. Each kind has a translated label. */
    enum Kind {
        PRIVATE_KEY("privatekey"),
        AUTHORIZATION("authorization"),
        COOKIE("cookie"),
        CREDENTIAL("credential"),
        TOKEN("token"),
        SECRET("secret"),
        EMAIL("email"),
        IP_ADDRESS("ipaddress"),
        REDACTED_FORM("redactedform");

        private final String key;

        Kind(String key) {
            this.key = key;
        }

        /** The message key suffix of the label, such as {@code email}. */
        String key() {
            return key;
        }
    }

    record Finding(int start, int end, Kind kind) {}

    private static final String MARKER = "[REDACTED]";
    private static final int MAX_VALUE = 8192;

    // A name starts a word, or follows a JSON-escaped line break inside an HTTP message.
    private static final String AFTER_ESCAPE = "(?<=\\\\[rnt])";
    // A quote may be JSON-escaped, as in a request body a JSON report holds: {\"password\":\"x\"}.
    private static final String ASSIGN =
            "(?:\\\\?[\"'])?[ \\t]{0,4}+[:=][ \\t]{0,4}+(?:\\\\?[\"'])?";

    // The start of a word, or of a camelCase word inside a name: newPassword, dbPassword.
    private static final String NAME_START =
            "(?:(?<![A-Za-z0-9])|(?-i:(?<=[a-z0-9])(?=[A-Z]))|" + AFTER_ESCAPE + ")";

    // Check the first letter before testing the word boundary at every offset in the report.
    private static final Pattern HEADER =
            Pattern.compile(
                    "(?i)(?=[pasc])(?:(?<![\\w-])|"
                            + AFTER_ESCAPE
                            + ")(proxy-authorization|authorization|set-cookie|cookie)"
                            + ASSIGN);
    private static final Pattern CREDENTIAL =
            Pattern.compile("(?i)(?=b)(?:\\b|" + AFTER_ESCAPE + ")(?:bearer|basic)[ \\t]{1,4}+");
    private static final Pattern SECRET =
            Pattern.compile(
                    "(?i)(?=[acdijprst])"
                            + NAME_START
                            + "(?:password|passwd|pwd|passphrase|secret|client[_-]?secret"
                            + "|secret[_-]?key(?:[_-]?base)?"
                            + "|api[_-]?key|access[_-]?key|access[_-]?token|refresh[_-]?token"
                            + "|auth[_-]?token|id[_-]?token|token|session[_-]?id"
                            + "|code[_-]?verifier|client[_-]?assertion|device_code"
                            + "|jsessionid|phpsessid|private[_-]?key)"
                            + ASSIGN);
    private static final Pattern TOKEN =
            Pattern.compile(
                    // A JSON Web Token; its signature may be cut off, as in evidence cut short.
                    "eyJ[\\w-]{4,}+\\.eyJ[\\w-]{4,}+(?:\\.[\\w-]*+)?"
                            + "|(?:AKIA|ASIA)[0-9A-Z]{16}"
                            + "|gh[pousr]_[A-Za-z0-9]{36,}+"
                            + "|github_pat_\\w{22,}+"
                            + "|xox[abposr]-[A-Za-z0-9-]{10,}+"
                            + "|[rs]k_(?:live|test)_[A-Za-z0-9]{16,}+"
                            + "|AIza[\\w-]{35}"
                            + "|glpat-[\\w-]{20,}+");

    // A dotted quad after one of these words, or after a word that ends in "version", is a version
    // number. So is one after a product whose four-part versions appear in reports.
    private static final Set<String> VERSION_WORDS =
            Set.of("v", "ver", "version", "build", "release", "rev", "revision", "firmware");
    private static final Set<String> PRODUCTS =
            Set.of("wirezap", "zap", "chrome", "chromium", "firefox");
    private static final String VERSION_SEPARATORS = " \t\"'=:>(.\\";
    private static final int MAX_VERSION_SEPARATORS = 8;
    private static final int MAX_WORD = 64;

    private ReportSensitiveText() {}

    /**
     * Finds likely secrets and personal details in {@code text}, plus remaining occurrences and
     * other forms of passages redacted earlier in the review. Findings are sorted by start and
     * never overlap.
     */
    static List<Finding> find(String text, Collection<String> redactedPassages) {
        var found = new ArrayList<Finding>();
        // Added first, so a form of a redacted passage keeps that label over a pattern's.
        ReportTextForms forms = null;
        for (String passage : redactedPassages) {
            if (ReportTextForms.searchable(passage)) {
                if (forms == null) {
                    forms = ReportTextForms.in(text);
                }
                int[] ranges = forms.find(passage);
                for (int i = 0; i < ranges.length; i += 2) {
                    found.add(new Finding(ranges[i], ranges[i + 1], Kind.REDACTED_FORM));
                }
            }
        }
        privateKeys(text, found);
        boolean hasAssignments = text.indexOf(':') >= 0 || text.indexOf('=') >= 0;
        if (hasAssignments) {
            headerValues(text, found);
        }
        values(text, CREDENTIAL, Kind.CREDENTIAL, ReportSensitiveText::credentialChar, found);
        if (hasAssignments) {
            values(text, SECRET, Kind.SECRET, ReportSensitiveText::secretChar, found);
        }
        tokens(text, found);
        if (text.indexOf('@') >= 0 || text.contains("%40")) {
            emails(text, found);
        }
        if (text.indexOf('.') >= 0 || text.indexOf(':') >= 0) {
            ipAddresses(text, found);
        }
        // Prefer the earliest and then the longest finding, and drop what it already covers. A
        // finding that only starts inside it keeps the rest, as a private key whose first line
        // ends a Cookie header does. The sort is stable, so equal ranges keep the order above.
        found.sort(
                Comparator.comparingInt(Finding::start)
                        .thenComparing(Comparator.comparingInt(Finding::end).reversed()));
        int[] markers = markers(text);
        var result = new ArrayList<Finding>();
        int coveredEnd = 0;
        for (var finding : found) {
            int start = Math.max(finding.start(), coveredEnd);
            if (start > finding.start() && start < finding.end()) {
                // Skip the line break that usually ends the earlier finding.
                while (start < finding.end() && Character.isWhitespace(text.charAt(start))) {
                    start++;
                }
            }
            if (start < finding.end()
                    && finding.kind() == Kind.COOKIE
                    && containsMarker(markers, start, finding.end())) {
                // One cookie of the header was redacted: the others are still to review.
                if (cookiesAroundMarkers(text, markers, start, finding.end(), result)) {
                    coveredEnd = finding.end();
                }
                continue;
            }
            if (start >= finding.end()
                    || containsMarker(markers, start, finding.end())
                    || (start > finding.start() && !hasLetterOrDigit(text, start, finding.end()))) {
                continue;
            }
            result.add(
                    start == finding.start()
                            ? finding
                            : new Finding(start, finding.end(), finding.kind()));
            coveredEnd = finding.end();
        }
        return result;
    }

    /** The start of each redaction marker in the text, in order. */
    private static int[] markers(String text) {
        var starts = new int[16];
        int count = 0;
        for (int i = text.indexOf(MARKER); i >= 0; i = text.indexOf(MARKER, i + 1)) {
            if (count == starts.length) {
                starts = Arrays.copyOf(starts, count * 2);
            }
            starts[count++] = i;
        }
        return Arrays.copyOf(starts, count);
    }

    private static boolean containsMarker(int[] markers, int start, int end) {
        int index = Arrays.binarySearch(markers, start);
        int next = index >= 0 ? index : -index - 1;
        return next < markers.length && markers[next] + MARKER.length() <= end;
    }

    /**
     * Adds what a Cookie header's value holds besides its redaction markers: each run between them,
     * without the separators around it and without the name of a redacted value ({@code sid=}
     * before a marker).
     *
     * @return whether a finding was added.
     */
    private static boolean cookiesAroundMarkers(
            String text, int[] markers, int start, int end, List<Finding> result) {
        boolean added = false;
        int from = start;
        int index = Arrays.binarySearch(markers, start);
        for (int i = index >= 0 ? index : -index - 1; i < markers.length; i++) {
            if (markers[i] + MARKER.length() > end) {
                break;
            }
            added |= cookiesBetween(text, from, markers[i], result);
            from = markers[i] + MARKER.length();
        }
        return cookiesBetween(text, from, end, result) || added;
    }

    private static boolean cookiesBetween(String text, int start, int end, List<Finding> result) {
        int s = start;
        while (s < end && isCookieSeparator(text.charAt(s))) {
            s++;
        }
        int e = end;
        while (e > s && isCookieSeparator(text.charAt(e - 1))) {
            e--;
        }
        if (e > s && text.charAt(e - 1) == '=') {
            // The name of the cookie whose value was redacted.
            while (e > s && text.charAt(e - 1) != ';') {
                e--;
            }
            while (e > s && isCookieSeparator(text.charAt(e - 1))) {
                e--;
            }
        }
        if (e <= s || !hasLetterOrDigit(text, s, e)) {
            return false;
        }
        result.add(new Finding(s, e, Kind.COOKIE));
        return true;
    }

    private static boolean isCookieSeparator(char c) {
        return c == ';' || c == ',' || Character.isWhitespace(c);
    }

    private static boolean hasLetterOrDigit(String text, int start, int end) {
        for (int i = start; i < end; ) {
            int point = text.codePointAt(i);
            if (Character.isLetterOrDigit(point)) {
                return true;
            }
            i += Character.charCount(point);
        }
        return false;
    }

    private static void privateKeys(String text, List<Finding> found) {
        // Look up footers in one ordered pass so headers without a footer cost linear time.
        int footer = text.indexOf("-----END ");
        for (int start = text.indexOf("-----BEGIN "); start >= 0; ) {
            int headerEnd = text.indexOf("-----", start + 11);
            if (headerEnd < 0) {
                return;
            }
            String label = text.substring(start + 11, headerEnd);
            while (footer >= 0 && footer < headerEnd) {
                footer = text.indexOf("-----END ", footer + 1);
            }
            int end = headerEnd;
            // "RSA PRIVATE KEY", "PRIVATE KEY", and OpenPGP's "PGP PRIVATE KEY BLOCK".
            boolean privateKey = label.length() <= MAX_KEY_LABEL && label.contains("PRIVATE KEY");
            if (footer >= 0 && privateKey && text.startsWith(label + "-----", footer + 9)) {
                end = footer + 9 + label.length() + 5;
                found.add(new Finding(start, end, Kind.PRIVATE_KEY));
            } else if (privateKey) {
                // No footer: evidence cut short still shows the start of the key.
                int cut = keyMaterialEnd(text, headerEnd + 5);
                if (cut > headerEnd + 5) {
                    end = cut;
                    found.add(new Finding(start, end, Kind.PRIVATE_KEY));
                }
            }
            start = text.indexOf("-----BEGIN ", end);
        }
    }

    private static final int MAX_KEY_LABEL = 64;
    private static final int MAX_KEY_WITHOUT_FOOTER = 16384;
    private static final int MIN_KEY_MATERIAL = 16;

    /**
     * The end of the key material that follows a private key's header when its footer is missing:
     * the lines of Base64 (and the armor headers before them, such as {@code Proc-Type:}), up to
     * the first line that is neither, of which a Base64 start still counts (a line cut short). Line
     * breaks may be JSON-escaped.
     *
     * @return the end, or {@code from} if fewer than {@value #MIN_KEY_MATERIAL} characters of
     *     Base64 follow.
     */
    private static int keyMaterialEnd(String text, int from) {
        int limit = Math.min(text.length(), from + MAX_KEY_WITHOUT_FOOTER);
        int end = from;
        int material = 0;
        int i = from;
        while (i < limit) {
            // The line break before the line.
            int line = i;
            while (line < limit && (text.charAt(line) == '\n' || text.charAt(line) == '\r')) {
                line++;
            }
            while (line + 1 < limit
                    && text.charAt(line) == '\\'
                    && (text.charAt(line + 1) == 'n' || text.charAt(line + 1) == 'r')) {
                line += 2;
            }
            if (line == i && i > from) {
                break;
            }
            // An indented key, as a report quotes it.
            if (line > i) {
                while (line < limit && (text.charAt(line) == ' ' || text.charAt(line) == '\t')) {
                    line++;
                }
            }
            int lineEnd = line;
            while (lineEnd < limit && !isLineEnd(text, lineEnd)) {
                lineEnd++;
            }
            int base64 = line;
            while (base64 < lineEnd && isBase64Char(text.charAt(base64))) {
                base64++;
            }
            if (base64 == lineEnd && lineEnd > line) {
                material += lineEnd - line;
                end = lineEnd;
            } else if (material == 0 && isArmorHeader(text, line, lineEnd)) {
                end = lineEnd;
            } else if (lineEnd == line && lineEnd < limit) {
                // A blank line, as after the armor headers.
            } else {
                // Not key material: its Base64 start, if any, is a line cut short.
                if (base64 - line >= 8) {
                    material += base64 - line;
                    end = base64;
                }
                break;
            }
            if (lineEnd <= i) {
                break;
            }
            i = lineEnd;
        }
        return material >= MIN_KEY_MATERIAL ? end : from;
    }

    private static boolean isBase64Char(char c) {
        return isAsciiLetterOrDigit(c) || c == '+' || c == '/' || c == '=';
    }

    /** "Proc-Type: 4,ENCRYPTED", "Version: GnuPG v2": a name, a colon and a blank. */
    private static boolean isArmorHeader(String text, int start, int end) {
        int i = start;
        while (i < end && (isAsciiLetterOrDigit(text.charAt(i)) || text.charAt(i) == '-')) {
            i++;
        }
        return i > start && i + 1 < end && text.charAt(i) == ':' && text.charAt(i + 1) == ' ';
    }

    /** The rest of an Authorization or Cookie header line, or of its JSON-escaped form. */
    private static void headerValues(String text, List<Finding> found) {
        var matcher = HEADER.matcher(text);
        int from = 0;
        while (from < text.length() && matcher.find(from)) {
            int start = matcher.end();
            if (jsonLiteral(text, start)) {
                from = start;
                continue;
            }
            // A raw header can have quoted parts, e.g. Cookie: sid="one"; theme=dark.
            // Only a quote around the entire value or enclosing JSON ends the header early.
            boolean raw =
                    text.charAt(matcher.end(1)) == ':'
                            && text.charAt(start - 1) != '"'
                            && startsLine(text, matcher.start());
            if (raw && text.charAt(start - 1) == '\'') {
                start--; // A cookie name can itself start with an apostrophe.
            }
            int end = raw ? start : quotedValueEnd(text, start);
            if (end == start) {
                while (end < text.length()
                        && end - start < MAX_VALUE
                        && !isLineEnd(text, end)
                        && (raw || text.charAt(end) != '"')) {
                    end++;
                }
                if (!raw && end > start && end < text.length() && text.charAt(end - 1) == '\\') {
                    // The backslash of a JSON-escaped quote around an entire header line.
                    end--;
                }
            }
            end = trimEnd(text, start, end);
            if (end > start) {
                String name = matcher.group(1).toLowerCase(Locale.ROOT);
                found.add(
                        new Finding(
                                start,
                                end,
                                name.endsWith("cookie") ? Kind.COOKIE : Kind.AUTHORIZATION));
            }
            from = Math.max(end, matcher.end());
        }
    }

    private static boolean startsLine(String text, int start) {
        while (start > 0 && (text.charAt(start - 1) == ' ' || text.charAt(start - 1) == '\t')) {
            start--;
        }
        return start == 0 || text.charAt(start - 1) == '\r' || text.charAt(start - 1) == '\n';
    }

    private interface CharTest {
        boolean test(char c);
    }

    // JSON null and booleans carry no secret. Keep their quoted spellings, raw headers and
    // query/form values such as password=false, where those same bytes can be a real password.
    private static boolean jsonLiteral(String text, int start) {
        int end;
        if (text.startsWith("null", start) || text.startsWith("true", start)) {
            end = start + 4;
        } else if (text.startsWith("false", start)) {
            end = start + 5;
        } else {
            return false;
        }
        while (end < text.length() && Character.isWhitespace(text.charAt(end))) {
            end++;
        }
        return end < text.length()
                && (text.charAt(end) == ',' || text.charAt(end) == '}')
                && followsJsonKey(text, start);
    }

    /** A quoted key and colon immediately before the value, allowing whitespace. */
    private static boolean followsJsonKey(String text, int start) {
        int colon = start - 1;
        while (colon >= 0 && Character.isWhitespace(text.charAt(colon))) {
            colon--;
        }
        if (colon < 1 || text.charAt(colon) != ':') {
            return false;
        }
        int quote = colon - 1;
        while (quote >= 0 && Character.isWhitespace(text.charAt(quote))) {
            quote--;
        }
        return quote >= 0 && text.charAt(quote) == '"';
    }

    private static void values(
            String text, Pattern keyword, Kind kind, CharTest valueChar, List<Finding> found) {
        var matcher = keyword.matcher(text);
        int from = 0;
        while (from < text.length() && matcher.find(from)) {
            int start = matcher.end();
            if (kind == Kind.SECRET && jsonLiteral(text, start)) {
                from = start;
                continue;
            }
            int end = start;
            boolean digitOrSymbol = false;
            int upper = 0;
            int lower = 0;
            while (end < text.length()
                    && end - start < MAX_VALUE
                    && valueChar.test(text.charAt(end))
                    && !isLineEnd(text, end)) {
                char c = text.charAt(end);
                digitOrSymbol |= !Character.isLetter(c);
                upper += Character.isUpperCase(c) ? 1 : 0;
                lower += Character.isLowerCase(c) ? 1 : 0;
                end++;
            }
            if (kind == Kind.SECRET) {
                // A quoted secret may have spaces: all of it, to its closing quote.
                end = Math.max(end, quotedValueEnd(text, start));
            }
            end = trimEnd(text, start, end);
            if (text.startsWith(MARKER, start)) {
                from = Math.max(start + MARKER.length(), matcher.end());
                continue;
            }
            // A Base64 or opaque credential has a digit, a symbol or mixed case, unlike prose
            // such as "Basic authentication".
            boolean plausible =
                    kind == Kind.CREDENTIAL
                            ? end - start >= 8 && (digitOrSymbol || (upper > 1 && lower > 1))
                            : end - start >= 3;
            if (plausible) {
                found.add(new Finding(start, end, kind));
            }
            from = Math.max(end, matcher.end());
        }
    }

    /**
     * The end of a value that starts right after a quote: the matching quote on the same line (the
     * backslash of a JSON-escaped one is left out), or {@code start} when the value is not quoted
     * or its quote does not close.
     */
    private static int quotedValueEnd(String text, int start) {
        if (start == 0 || start >= text.length()) {
            return start;
        }
        char quote = text.charAt(start - 1);
        if (quote != '"' && quote != '\'') {
            return start;
        }
        boolean escaped = start >= 2 && text.charAt(start - 2) == '\\';
        // A literal \n in a JSON string is part of its value. In a raw header within a
        // quoted message, the same escape starts the next line.
        boolean json = quote == '"' && followsJsonKey(text, start - (escaped ? 2 : 1));
        int slashes = 0;
        for (int end = start; end < text.length() && end - start < MAX_VALUE; end++) {
            char c = text.charAt(end);
            if (c == quote) {
                // In an embedded JSON string an inner escaped quote has three backslashes,
                // while a closing quote has one. Each literal backslash adds four more.
                if (escaped && slashes % 4 == 1) {
                    return end - 1;
                }
                if (slashes % 2 == 0) {
                    return escaped ? start : end;
                }
            }
            if (c == '\n' || c == '\r' || (!json && isLineEnd(text, end))) {
                return start;
            }
            slashes = c == '\\' ? slashes + 1 : 0;
        }
        return start;
    }

    private static boolean credentialChar(char c) {
        return isAsciiLetterOrDigit(c) || "-._~+/=".indexOf(c) >= 0;
    }

    private static boolean secretChar(char c) {
        return c > ' ' && "\"'&,;<>\\)]}".indexOf(c) < 0;
    }

    private static boolean isAsciiLetterOrDigit(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
    }

    private static boolean tokenChar(char c) {
        return isAsciiLetterOrDigit(c) || c == '_' || c == '-' || c == '.';
    }

    /** Known key and token formats, matched against whole words. */
    private static void tokens(String text, List<Finding> found) {
        var matcher = TOKEN.matcher(text);
        for (int i = 0; i < text.length(); ) {
            if (!tokenChar(text.charAt(i))) {
                i++;
                continue;
            }
            int start = i;
            while (i < text.length() && tokenChar(text.charAt(i))) {
                i++;
            }
            int end = i;
            while (end > start && text.charAt(end - 1) == '.') {
                end--;
            }
            // Both the shortest two-part token and the shortest xox… value have 15 characters.
            if (end - start >= 15 && matcher.region(start, end).matches()) {
                found.add(new Finding(start, end, Kind.TOKEN));
            }
        }
    }

    private static boolean localChar(char c) {
        return isAsciiLetterOrDigit(c) || "._%+-".indexOf(c) >= 0;
    }

    /**
     * True if a URL escape of a character that cannot be part of an address ends at {@code end}, as
     * {@code %3D} does in {@code u%3Dbob%40example.org}, so the address starts after it.
     */
    private static boolean encodedDelimiterBefore(String text, int end, int limit) {
        if (end - 3 < limit || text.charAt(end - 3) != '%') {
            return false;
        }
        int high = Character.digit(text.charAt(end - 2), 16);
        int low = Character.digit(text.charAt(end - 1), 16);
        if (high < 0 || low < 0 || text.charAt(end - 2) > 'f' || text.charAt(end - 1) > 'f') {
            return false;
        }
        return !localChar((char) (high << 4 | low));
    }

    private static boolean domainChar(char c) {
        return isAsciiLetterOrDigit(c) || c == '.' || c == '-';
    }

    /** Email addresses, including the {@code %40} form in URLs. */
    private static void emails(String text, List<Finding> found) {
        int previousEnd = 0;
        for (int i = 0; i < text.length(); i++) {
            int separator;
            if (text.charAt(i) == '@') {
                separator = 1;
            } else if (text.charAt(i) == '%' && text.startsWith("%40", i)) {
                separator = 3;
            } else {
                continue;
            }
            int start = i;
            while (start > previousEnd
                    && localChar(text.charAt(start - 1))
                    && !encodedDelimiterBefore(text, start, previousEnd)) {
                start--;
            }
            while (start < i && text.charAt(start) == '.') {
                start++;
            }
            int domainStart = i + separator;
            int end = domainStart;
            while (end < text.length() && domainChar(text.charAt(end))) {
                end++;
            }
            while (end > domainStart && !isAsciiLetterOrDigit(text.charAt(end - 1))) {
                end--;
            }
            // Search back only within this domain, so the search stays linear.
            int dot = end - 1;
            while (dot > domainStart && text.charAt(dot) != '.') {
                dot--;
            }
            if (start < i
                    && dot > domainStart
                    && end - dot > 2
                    && text.substring(dot + 1, end).chars().allMatch(Character::isLetter)) {
                found.add(new Finding(start, end, Kind.EMAIL));
                previousEnd = end;
                i = end - 1;
            } else {
                // A later address cannot reach back past this separator.
                previousEnd = domainStart;
                i = domainStart - 1;
            }
        }
    }

    private static void ipAddresses(String text, List<Finding> found) {
        for (int i = 0; i < text.length(); ) {
            char c = text.charAt(i);
            boolean compressed =
                    c == ':'
                            && text.startsWith("::", i)
                            && (i == 0 || !isWordChar(text.charAt(i - 1)));
            if (!compressed && (c > 'f' || Character.digit(c, 16) < 0)) {
                i++;
                continue;
            }
            // A run of hexadecimal digits, colons and dots covers both address families.
            int start = i;
            int dots = 0;
            boolean colon = false;
            while (i < text.length()) {
                char next = text.charAt(i);
                boolean hex = next <= 'f' && Character.digit(next, 16) >= 0;
                if (!hex && next != ':' && next != '.') {
                    break;
                }
                dots += next == '.' ? 1 : 0;
                colon |= next == ':';
                i++;
            }
            int end = i;
            while (end > start && text.charAt(end - 1) == '.') {
                end--;
                dots--;
            }
            if (end - start > 1 && text.charAt(end - 1) == ':' && text.charAt(end - 2) != ':') {
                end--;
            }
            boolean standsAlone =
                    (start == 0 || !isWordChar(text.charAt(start - 1)))
                            && (end == text.length() || !isWordChar(text.charAt(end)));
            if (!standsAlone || end - start < 3) {
                continue;
            }
            if (dots >= 3) {
                // An IPv4 address may have a port or a prefix such as ::ffff:. Check each
                // part in place, without splitting a whole line of punctuation into strings.
                int offset = start;
                for (int p = start; p <= end; p++) {
                    if (p == end || text.charAt(p) == ':') {
                        if (isIpv4(text, offset, p) && !isVersion(text, offset)) {
                            found.add(new Finding(offset, p, Kind.IP_ADDRESS));
                        }
                        offset = p + 1;
                    }
                }
            } else if (dots == 0 && colon && end - start <= 39) {
                String candidate = text.substring(start, end);
                // Redacting the dotted part of a mapped address leaves its prefix in place.
                if (candidate.equalsIgnoreCase("::ffff") && text.startsWith(":" + MARKER, end)) {
                    continue;
                }
                if (isIpv6(candidate)) {
                    found.add(new Finding(start, end, Kind.IP_ADDRESS));
                }
            }
        }
    }

    /**
     * True if the dotted quad at {@code start} reads as a version number: it follows a version word
     * or a known product, perhaps after quotes, spaces, a colon or an equals sign, as in {@code
     * version 1.2.3.4} or {@code "appVersion":"10.0.0.1"}, or it follows a product token, as in
     * {@code Chrome/120.0.0.0} in a User-Agent or Server header. Any other word, such as Server or
     * Host, leaves the quad an address. Only a bounded stretch before the quad is read.
     */
    private static boolean isVersion(String text, int start) {
        if (start > 0 && text.charAt(start - 1) == '/') {
            return isProductToken(text, start - 1);
        }
        int end = start;
        while (end > 0
                && start - end < MAX_VERSION_SEPARATORS
                && VERSION_SEPARATORS.indexOf(text.charAt(end - 1)) >= 0) {
            end--;
        }
        int word = end;
        while (word > 0 && end - word < MAX_WORD && isNameChar(text.charAt(word - 1))) {
            word--;
        }
        String name = text.substring(word, end).toLowerCase(Locale.ROOT);
        return VERSION_WORDS.contains(name) || name.endsWith("version") || PRODUCTS.contains(name);
    }

    /**
     * True if a product name, such as {@code Chrome} or {@code Microsoft-IIS}, ends at {@code
     * slash} and starts a value, unlike a URL path segment or a host name.
     */
    private static boolean isProductToken(String text, int slash) {
        int token = slash;
        while (token > 0 && slash - token < MAX_WORD && isNameChar(text.charAt(token - 1))) {
            token--;
        }
        if (token == slash || !isAsciiLetter(text.charAt(token))) {
            return false;
        }
        if (token == 0 || " \t(,;\"'[".indexOf(text.charAt(token - 1)) >= 0) {
            return true;
        }
        // A new line can also start a relative path such as hosts/192.0.2.5/status.
        // Suppress only known product versions there.
        if (text.charAt(token - 1) == '\n' || text.charAt(token - 1) == '\r') {
            String product = text.substring(token, slash).toLowerCase(Locale.ROOT);
            return PRODUCTS.contains(product) || product.equals("microsoft-iis");
        }
        return false;
    }

    private static boolean isNameChar(char c) {
        return isAsciiLetterOrDigit(c) || c == '-' || c == '_';
    }

    private static boolean isAsciiLetter(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    }

    private static boolean isWordChar(char c) {
        return Character.isLetterOrDigit(c) || c == '_';
    }

    private static boolean isIpv4(String text, int start, int end) {
        if (end - start < 7 || end - start > 15) {
            return false;
        }
        boolean nonZeroPrefix = false;
        for (int i = 0; i < 4; i++) {
            int value = 0;
            int part = start;
            while (start < end && text.charAt(start) != '.') {
                int digit = text.charAt(start++) - '0';
                if (digit < 0 || digit > 9 || start - part > 3) {
                    return false;
                }
                value = value * 10 + digit;
            }
            if (start == part || value > 255 || (i == 0 && value == 127)) {
                return false;
            }
            nonZeroPrefix |= i < 3 && value != 0;
            start++;
        }
        // Loopback and unspecified addresses identify nobody.
        return nonZeroPrefix && start == end + 1;
    }

    static boolean isIpv6(String candidate) {
        int compressed = candidate.indexOf("::");
        if (compressed != candidate.lastIndexOf("::") || candidate.contains(":::")) {
            return false;
        }
        String[] groups;
        if (compressed >= 0) {
            String head = candidate.substring(0, compressed);
            String tail = candidate.substring(compressed + 2);
            String[] left = head.isEmpty() ? new String[0] : head.split(":", -1);
            String[] right = tail.isEmpty() ? new String[0] : tail.split(":", -1);
            if (left.length + right.length > 7) {
                return false;
            }
            groups = new String[left.length + right.length];
            System.arraycopy(left, 0, groups, 0, left.length);
            System.arraycopy(right, 0, groups, left.length, right.length);
        } else {
            groups = candidate.split(":", -1);
            if (groups.length != 8) {
                return false;
            }
        }
        boolean address = false;
        for (int i = 0; i < groups.length; i++) {
            String group = groups[i];
            if (group.isEmpty() || group.length() > 4) {
                return false;
            }
            int value = Integer.parseInt(group, 16);
            // Only a final 1 preceded solely by zeroes is loopback. In 1:: it is the first group.
            address |=
                    value > 1
                            || (value == 1 && (i + 1 < groups.length || candidate.endsWith("::")));
        }
        return address;
    }

    private static boolean isLineEnd(String text, int i) {
        char c = text.charAt(i);
        // Also stop at a JSON-escaped line break inside an HTTP message.
        return c == '\n'
                || c == '\r'
                || (c == '\\'
                        && i + 1 < text.length()
                        && (text.charAt(i + 1) == 'r' || text.charAt(i + 1) == 'n'));
    }

    private static int trimEnd(String text, int start, int end) {
        while (end > start && Character.isWhitespace(text.charAt(end - 1))) {
            end--;
        }
        // A value cut at its length limit keeps a surrogate pair whole.
        if (end > start
                && end < text.length()
                && Character.isHighSurrogate(text.charAt(end - 1))
                && Character.isLowSurrogate(text.charAt(end))) {
            end--;
        }
        return end;
    }
}
