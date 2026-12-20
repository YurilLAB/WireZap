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

import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.UnaryOperator;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Masks secrets in what the crawl records about requests it did not send (the attack surface) and
 * in the targets of its gaps: values of parameters named for a secret (passwords, tokens, keys,
 * session IDs, anti-CSRF values, card data), and JSON Web Tokens anywhere. The record keeps the
 * names, so what a request would send stays readable; the values do not leave the crawl.
 */
final class Redactor {

    static final String MASK = "[redacted]";

    /**
     * The passes over a text at most. A pass masks what it reads, but a name or a value it decodes
     * on the way (a name written with escapes, pairs carried escaped in a value) can show a secret
     * that only the next pass masks; what still changes after these passes is masked whole.
     */
    private static final int MAX_PASSES = 4;

    /** Words that, in a parameter's name, make its value a secret. */
    private static final Set<String> SECRET_WORDS =
            Set.of(
                    "pass",
                    "password",
                    "passwd",
                    "passphrase",
                    "passcode",
                    "pwd",
                    "pw",
                    "secret",
                    "token",
                    "csrf",
                    "xsrf",
                    "nonce",
                    "apikey",
                    "session",
                    "sessionid",
                    "sessid",
                    "sid",
                    "jsessionid",
                    "phpsessid",
                    "auth",
                    "authorization",
                    "bearer",
                    "credential",
                    "credentials",
                    "signature",
                    "sig",
                    "otp",
                    "pin",
                    "cvv",
                    "cvc",
                    "ssn");

    /** Run-together names (no word breaks) that hold a secret. */
    private static final List<String> SECRET_PARTS =
            List.of(
                    "password",
                    "passwd",
                    "passphrase",
                    "secret",
                    "token",
                    "csrf",
                    "xsrf",
                    "nonce",
                    "apikey",
                    "sessionid",
                    "sessid",
                    "privatekey",
                    "cardnumber",
                    "ccnumber");

    /** A word "key" names a secret next to these ({@code api_key}, {@code privateKey}). */
    private static final Set<String> KEY_QUALIFIERS =
            Set.of("api", "private", "secret", "access", "client", "signing", "encryption");

    private static final Pattern JWT =
            Pattern.compile("eyJ[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_-]*");

    /**
     * {@code name=value} in a query, a fragment ({@code #access_token=...}) or a form body, one
     * pair to a line in a {@code text/plain} form's.
     */
    private static final Pattern PAIR =
            Pattern.compile("(^|[?&;#])([^=&;?#\\s]+)=([^&;#\\s]*)", Pattern.MULTILINE);

    /** A path parameter, {@code ;name=value}: its value ends at the next parameter or segment. */
    private static final Pattern PATH_PARAM = Pattern.compile("(;)([^=;/?#\\s]+)=([^;/?#\\s]*)");

    /**
     * The line of a part of a multipart body that names it: group 1 or 2 is the name. The part's
     * other header lines are read in a loop, not by the pattern: a body of many lines neither
     * recurses nor is read once for each of its lines.
     */
    private static final Pattern MULTIPART_HEAD =
            Pattern.compile(
                    "Content-Disposition:[^\\r\\n]*?\\bname=(?:\"([^\"\\r\\n]*)\"|([^;\\s\"]+))"
                            + "[^\\r\\n]*+",
                    Pattern.CASE_INSENSITIVE);

    private static final Pattern BOUNDARY =
            Pattern.compile("(?i)\\bboundary=(?:\"([^\"]+)\"|([^;\\s]+))");

    /** {@code name=value} in running text (a reason), after a break. */
    private static final Pattern TEXT_PAIR =
            Pattern.compile("(^|[?&;#\\s(\\[{,:])([A-Za-z0-9_.\\[\\]%-]+)=([^&;#\\s)},]*)");

    /** As {@link #PATH_SECRET}, in running text: the value ends where a word of the text would. */
    private static final Pattern TEXT_SECRET =
            Pattern.compile("(?i)((?:^|[^a-z])(?:nonce|csrf|xsrf|token)[:=])([^/?#;&\\s)},]+)");

    /** A text or a CDATA value of an XML element, or the value of an attribute. */
    private static final Pattern XML_ELEMENT =
            Pattern.compile("<([A-Za-z_][\\w:.-]*)((?:\\s[^<>]*)?)>([^<]+)</\\1\\s*>");

    private static final Pattern XML_ATTRIBUTE =
            Pattern.compile("(\\s)([A-Za-z_][\\w:.-]*)=(\"[^\"<]*\"|'[^'<]*')");

    /** How deep a URL carried in a parameter's value is read ({@code next=/reset?token=...}). */
    private static final int MAX_NESTING = 3;

    /** A one-time value written into a path segment ({@code admin-nonce:3d9f...}). */
    private static final Pattern PATH_SECRET =
            Pattern.compile("(?i)((?:^|[^a-z])(?:nonce|csrf|xsrf|token)[:=])([^/?#;]+)");

    private Redactor() {}

    /** Whether a parameter of this name holds a secret. */
    static boolean isSecretName(String name) {
        if (name == null || name.isEmpty()) {
            return false;
        }
        List<String> words = RiskClassifier.words(name);
        for (int i = 0; i < words.size(); i++) {
            // pass1, pwd2, token_3: a number after the word does not make it another word.
            String w = stripDigits(words.get(i));
            if (SECRET_WORDS.contains(w)) {
                return true;
            }
            if (w.equals("key")
                    && ((i > 0 && KEY_QUALIFIERS.contains(words.get(i - 1)))
                            || words.size() == 1)) {
                return true;
            }
        }
        String joined = String.join("", words);
        for (String part : SECRET_PARTS) {
            if (joined.contains(part)) {
                return true;
            }
        }
        return false;
    }

    private static String stripDigits(String word) {
        int end = word.length();
        while (end > 0 && Character.isDigit(word.charAt(end - 1))) {
            end--;
        }
        return end == 0 ? word : word.substring(0, end);
    }

    /** A URL, or text holding URLs, with the values of secret parameters and tokens masked. */
    static String url(String url) {
        return settled(url, Redactor::urlOnce);
    }

    private static String urlOnce(String url) {
        try {
            return url(url, 0);
        } catch (StackOverflowError e) {
            // Nothing here recurses with its input; were that to change, the record still holds
            // no secret.
            return MASK;
        }
    }

    /**
     * Running text (the reason of a gap or of a refused action) with what it quotes of a request
     * masked: the values of secret parameters, tokens in a path, JSON Web Tokens.
     */
    static String text(String text) {
        return settled(text, Redactor::textOnce);
    }

    private static String textOnce(String text) {
        if (text == null || text.isEmpty()) {
            return text;
        }
        try {
            String masked =
                    TEXT_SECRET
                            .matcher(text)
                            .replaceAll(m -> Matcher.quoteReplacement(m.group(1) + MASK));
            return jwts(mask(TEXT_PAIR.matcher(masked), MAX_NESTING));
        } catch (StackOverflowError e) {
            return MASK;
        }
    }

    private static String url(String url, int depth) {
        if (url == null || url.isEmpty()) {
            return url;
        }
        // The path and the query apart: a path parameter's value ends at the query.
        int query = url.indexOf('?');
        String path = query < 0 ? url : url.substring(0, query);
        String rest = query < 0 ? "" : url.substring(query);
        path = mask(PATH_PARAM.matcher(path), depth);
        path =
                PATH_SECRET
                        .matcher(path)
                        .replaceAll(m -> Matcher.quoteReplacement(m.group(1) + MASK));
        return jwts(path + pairs(rest, depth));
    }

    /** A request body, by its media type, with the values of secret fields masked. */
    static String body(String contentType, String body) {
        return settled(body, b -> bodyOnce(contentType, b));
    }

    /**
     * Masks again until a pass changes nothing, so that masking what was masked changes nothing
     * either.
     */
    private static String settled(String text, UnaryOperator<String> pass) {
        String last = text;
        for (int i = 0; i < MAX_PASSES; i++) {
            String next = pass.apply(last);
            if (next == null || next.equals(last)) {
                return next;
            }
            last = next;
        }
        return MASK;
    }

    private static String bodyOnce(String contentType, String body) {
        if (body == null || body.isEmpty()) {
            return body;
        }
        String type = contentType == null ? "" : contentType.toLowerCase(Locale.ROOT);
        try {
            String masked;
            // By what the body is when its type does not say: a script that sends JSON without
            // naming a type sends it as text/plain.
            // A form's type says what it is: a form body whose first field starts with "<" was read
            // as XML, and its password left as it was.
            char first = body.charAt(skipSpace(body, 0) < body.length() ? skipSpace(body, 0) : 0);
            boolean form = type.contains("x-www-form-urlencoded");
            if (type.contains("multipart/")) {
                masked = multipart(contentType, body);
            } else if (type.contains("json") || (!form && (first == '{' || first == '['))) {
                masked = json(body);
            } else if (type.contains("xml") || (!form && first == '<')) {
                masked = xml(body);
            } else {
                masked = pairs(body, 0);
            }
            return jwts(masked);
        } catch (StackOverflowError e) {
            return MASK;
        }
    }

    private static String pairs(String s, int depth) {
        return mask(PAIR.matcher(s), depth);
    }

    /**
     * Masks the value (group 3) of each match whose name (group 2) holds a secret, and the secrets
     * of a URL another parameter's value carries ({@code next=/reset?token=abc}).
     */
    private static String mask(Matcher m, int depth) {
        StringBuilder out = new StringBuilder();
        while (m.find()) {
            String name = RiskClassifier.percentDecoded(m.group(2));
            String value = m.group(3);
            if (!value.isEmpty()) {
                value = isSecretName(name) ? MASK : nested(value, depth);
            }
            String replacement = m.group(1) + m.group(2) + "=" + value;
            m.appendReplacement(out, Matcher.quoteReplacement(replacement));
        }
        m.appendTail(out);
        return out.toString();
    }

    /** A parameter's value with the secrets of the URL or the pairs it carries masked. */
    private static String nested(String value, int depth) {
        if (depth >= MAX_NESTING || value.length() < 3) {
            return value;
        }
        if (value.indexOf('=') >= 0) {
            return value.indexOf('?') >= 0 ? url(value, depth + 1) : pairs(value, depth + 1);
        }
        if (value.indexOf('%') < 0) {
            return value;
        }
        String decoded = RiskClassifier.percentDecoded(value);
        if (decoded.equals(value) || decoded.indexOf('=') < 0) {
            return value;
        }
        String masked = nested(decoded, depth);
        if (masked.equals(decoded)) {
            return value;
        }
        // The record shows the carried URL readable, its secrets masked; what would end the
        // outer value stays escaped.
        StringBuilder out = new StringBuilder(masked.length() + 8);
        for (int i = 0; i < masked.length(); i++) {
            char c = masked.charAt(i);
            switch (c) {
                case '&' -> out.append("%26");
                case ';' -> out.append("%3B");
                case '#' -> out.append("%23");
                case '%' -> out.append("%25");
                default -> {
                    if (c <= ' ') {
                        out.append('%').append(String.format("%02X", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        return out.toString();
    }

    /** An XML text with the values of the elements and attributes named for a secret masked. */
    private static String xml(String body) {
        Matcher m = XML_ELEMENT.matcher(body);
        StringBuilder out = new StringBuilder(body.length());
        while (m.find()) {
            String name = m.group(1).substring(m.group(1).indexOf(':') + 1);
            String replacement =
                    isSecretName(name) && !m.group(3).isBlank()
                            ? "<" + m.group(1) + m.group(2) + ">" + MASK + "</" + m.group(1) + ">"
                            : m.group();
            m.appendReplacement(out, Matcher.quoteReplacement(replacement));
        }
        m.appendTail(out);
        m = XML_ATTRIBUTE.matcher(out.toString());
        out = new StringBuilder(body.length());
        while (m.find()) {
            String name = m.group(2).substring(m.group(2).indexOf(':') + 1);
            String value = m.group(3);
            String replacement =
                    isSecretName(name) && value.length() > 2
                            ? m.group(1)
                                    + m.group(2)
                                    + "="
                                    + value.charAt(0)
                                    + MASK
                                    + value.charAt(0)
                            : m.group();
            m.appendReplacement(out, Matcher.quoteReplacement(replacement));
        }
        m.appendTail(out);
        return out.toString();
    }

    /**
     * A JSON text with the value of every member named for a secret masked: a string, a number, and
     * an array or an object whole. Read in one pass over the text, which is otherwise kept as it
     * is; the names are read with their escapes undone ({@code "\u0070assword"}).
     */
    private static String json(String body) {
        int n = body.length();
        StringBuilder out = new StringBuilder(n);
        int i = 0;
        while (i < n) {
            char c = body.charAt(i);
            if (c != '"') {
                out.append(c);
                i++;
                continue;
            }
            int end = stringEnd(body, i);
            int colon = skipSpace(body, end);
            if (colon >= n || body.charAt(colon) != ':') {
                // A value, or a string cut short.
                out.append(body, i, end);
                i = end;
                continue;
            }
            int value = skipSpace(body, colon + 1);
            String name = unescaped(body, i, end);
            out.append(body, i, value);
            i = value;
            if (value >= n || !isSecretName(name)) {
                continue;
            }
            int valueEnd = valueEnd(body, value);
            String text = body.substring(value, valueEnd);
            char first = body.charAt(value);
            boolean masks =
                    (first == '"' && !text.equals("\"\""))
                            || first == '['
                            || first == '{'
                            || first == '-'
                            || Character.isDigit(first);
            if (masks && !text.equals("[]") && !text.equals("{}")) {
                out.append('"').append(MASK).append('"');
            } else {
                out.append(text);
            }
            i = valueEnd;
        }
        return out.toString();
    }

    /** The index after the string that opens at {@code start}, or the end of the text. */
    private static int stringEnd(String s, int start) {
        int n = s.length();
        int i = start + 1;
        while (i < n) {
            char c = s.charAt(i);
            if (c == '\\') {
                i += 2;
            } else if (c == '"') {
                return i + 1;
            } else {
                i++;
            }
        }
        return n;
    }

    private static int skipSpace(String s, int i) {
        while (i < s.length() && Character.isWhitespace(s.charAt(i))) {
            i++;
        }
        return i;
    }

    /** The index after the JSON value that starts at {@code start}. */
    private static int valueEnd(String s, int start) {
        int n = s.length();
        char first = s.charAt(start);
        if (first == '"') {
            return stringEnd(s, start);
        }
        if (first == '[' || first == '{') {
            int depth = 0;
            int i = start;
            while (i < n) {
                char c = s.charAt(i);
                if (c == '"') {
                    i = stringEnd(s, i);
                    continue;
                }
                if (c == '[' || c == '{') {
                    depth++;
                } else if (c == ']' || c == '}') {
                    depth--;
                    if (depth == 0) {
                        return i + 1;
                    }
                }
                i++;
            }
            return n;
        }
        int i = start;
        while (i < n) {
            char c = s.charAt(i);
            if (c == ',' || c == '}' || c == ']' || Character.isWhitespace(c)) {
                break;
            }
            i++;
        }
        return i;
    }

    /** The text of the JSON string between the quotes at {@code start} and before {@code end}. */
    private static String unescaped(String s, int start, int end) {
        int last = Math.max(start + 1, end - 1);
        if (s.indexOf('\\', start) < 0 || s.indexOf('\\', start) >= last) {
            return s.substring(Math.min(start + 1, last), last);
        }
        StringBuilder out = new StringBuilder(last - start);
        int i = start + 1;
        while (i < last) {
            char c = s.charAt(i);
            if (c != '\\' || i + 1 >= last) {
                out.append(c);
                i++;
                continue;
            }
            char e = s.charAt(i + 1);
            if (e == 'u' && i + 6 <= last) {
                try {
                    out.append((char) Integer.parseInt(s.substring(i + 2, i + 6), 16));
                    i += 6;
                    continue;
                } catch (NumberFormatException ignore) {
                    // Not an escape: kept as written.
                }
            }
            out.append(e);
            i += 2;
        }
        return out.toString();
    }

    /**
     * A multipart body with the values of the parts named for a secret masked. A part's value ends
     * at the next boundary line: the boundary of the media type when it names one, else any line
     * that starts with two hyphens. A value the body ends in is masked to its end.
     */
    private static String multipart(String contentType, String body) {
        String delimiter = "--";
        Matcher b = BOUNDARY.matcher(contentType == null ? "" : contentType);
        if (b.find()) {
            delimiter = "--" + (b.group(1) != null ? b.group(1) : b.group(2));
        }
        Matcher m = MULTIPART_HEAD.matcher(body);
        int n = body.length();
        StringBuilder out = new StringBuilder(n);
        int from = 0;
        while (from < n && m.find(from)) {
            // The part's value starts after the blank line that ends its header lines.
            int valueStart = -1;
            int next = -1;
            int line = m.end();
            while (line < n) {
                int end = body.indexOf('\n', line);
                if (end < 0) {
                    break;
                }
                next = end + 1;
                if (body.startsWith("\n", next)) {
                    valueStart = next + 1;
                    break;
                }
                if (body.startsWith("\r\n", next)) {
                    valueStart = next + 2;
                    break;
                }
                if (body.startsWith(delimiter, next)) {
                    // The next part begins: this one has no value.
                    break;
                }
                line = next;
            }
            if (valueStart < 0) {
                if (next < 0 || line >= n || !body.startsWith(delimiter, next)) {
                    // No blank line from here on: no later part has a value either.
                    break;
                }
                out.append(body, from, next);
                from = next;
                continue;
            }
            int valueEnd = n;
            int at = body.indexOf("\n" + delimiter, valueStart - 1);
            if (at >= 0) {
                valueEnd = at > valueStart && body.charAt(at - 1) == '\r' ? at - 1 : at;
            }
            valueEnd = Math.max(valueEnd, valueStart);
            String name = m.group(1) != null ? m.group(1) : m.group(2);
            out.append(body, from, valueStart);
            if (isSecretName(name) && valueEnd > valueStart) {
                out.append(MASK);
            } else {
                out.append(body, valueStart, valueEnd);
            }
            from = valueEnd;
        }
        out.append(body, from, n);
        return out.toString();
    }

    private static String jwts(String s) {
        return JWT.matcher(s).replaceAll(MASK);
    }
}
