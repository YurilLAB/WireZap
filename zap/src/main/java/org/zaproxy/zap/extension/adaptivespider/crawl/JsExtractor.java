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

import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Finds endpoints in JavaScript where they are used (fetch, axios, jQuery, XMLHttpRequest.open,
 * location assignments, window.open) and path-like string literals. Template literals with
 * substitutions are skipped. Source maps are fetched (if in scope). Non-GET calls are listed, and
 * so are calls whose method cannot be told: {@code fetch(url, {method: 'DELETE'})}, {@code
 * $.ajax({url: ..., type: 'POST'})} and {@code fetch(url, options)} are not links to follow.
 *
 * <p>String literals are found by a linear hand scanner (no regex over the whole script, so a long
 * or hostile literal cannot overflow the stack); the patterns only ever see a short context window
 * before a literal and literals of at most {@link #MAX_LITERAL} characters.
 */
final class JsExtractor {

    static final int MAX_LITERAL = 2048;
    private static final int CONTEXT = 80;
    private static final Pattern CALL_CONTEXT =
            Pattern.compile(
                    "(?:\\bfetch|\\baxios(?:\\.(get|head|options|delete|post|put|patch|request))?"
                            + "|\\$\\.(get|getJSON|post|ajax)|\\bwindow\\.open"
                            + "|\\blocation\\.(?:assign|replace))\\s*+\\(\\s*+$");

    /** Calls that name their method in the options after the address, if they name one. */
    private static final Pattern OPTIONS_CALL =
            Pattern.compile("(?:\\bfetch|\\baxios(?:\\.request)?|\\$\\.ajax)\\s*+\\(\\s*+$");

    private static final Pattern AJAX_CALL = Pattern.compile("\\$\\.ajax\\s*+\\(\\s*+$");

    /** The address as a property of a settings object: {@code {url: '/x', type: 'POST'}}. */
    private static final Pattern URL_KEY =
            Pattern.compile("(?:^|[{,\\s])['\"]?url['\"]?\\s*+:\\s*+$");

    /** How far an options or settings object is read for its method. */
    static final int OPTIONS_WINDOW = 600;

    /** The method of a call that names one where the script cannot be read. */
    static final String UNKNOWN = "UNKNOWN";

    private static final Set<String> METHODS =
            Set.of("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE");

    private static final Pattern XHR_CONTEXT =
            Pattern.compile("\\.open\\s*+\\(\\s*+['\"]([A-Za-z]++)['\"]\\s*+,\\s*+$");
    private static final Pattern ASSIGN_CONTEXT =
            Pattern.compile("\\blocation(?:\\.href)?\\s*+=\\s*+$");

    /** A link the script builds: element.href = '...' or setAttribute('href', '...'). */
    private static final Pattern HREF_CONTEXT =
            Pattern.compile("(?:\\.href\\s*+=|\\.setAttribute\\(\\s*+['\"]href['\"]\\s*+,)\\s*+$");

    private static final Pattern RELATIVE =
            Pattern.compile(
                    "[A-Za-z0-9_\\-.~%]++(?:/[A-Za-z0-9_\\-.~%]*+)*+(?:\\?[A-Za-z0-9_\\-.~%=&]*+)?");
    private static final Pattern PATHLIKE =
            Pattern.compile(
                    "(?:https?://\\S++|/[A-Za-z0-9_\\-.~%]++(?:/[A-Za-z0-9_\\-.~%]*+)*+"
                            + "(?:\\?[A-Za-z0-9_\\-.~%=&]*+)?)");
    private static final Pattern SOURCE_MAP =
            Pattern.compile("^//[#@]\\s*+sourceMappingURL\\s*+=\\s*+(\\S++)");
    private static final Pattern GRAPHQL = Pattern.compile("(?i)/(?:graphql|gql)(?:[/?]|$)");

    private JsExtractor() {}

    /**
     * Reports the script's endpoints and path literals.
     *
     * @return the number of string literals too long to read (over {@link #MAX_LITERAL}).
     */
    static int extract(CanonicalUrl base, String js, DiscoverySource.Sink sink) {
        if (js == null || js.isEmpty()) {
            return 0;
        }
        int longLiterals = 0;
        Set<String> seen = new LinkedHashSet<>();
        int n = js.length();
        int i = 0;
        // The last character that is not blank or in a comment, and the word it ends if it is
        // part of one: they tell a regular expression from a division.
        char last = 0;
        int lastAt = -1;
        int wordStart = -1;
        int wordEnd = -2;
        while (i < n) {
            char c = js.charAt(i);
            if (c == '/' && i + 1 < n && js.charAt(i + 1) == '/') {
                int end = js.indexOf('\n', i);
                end = end < 0 ? n : end;
                Matcher sm = SOURCE_MAP.matcher(js.substring(i, Math.min(end, i + MAX_LITERAL)));
                if (sm.find()) {
                    sink.link(base, sm.group(1), Lead.SOURCE_JS, "", "source map");
                }
                i = end;
                continue;
            }
            if (c == '/' && i + 1 < n && js.charAt(i + 1) == '*') {
                int end = js.indexOf("*/", i + 2);
                i = end < 0 ? n : end + 2;
                continue;
            }
            if (c != '\'' && c != '"' && c != '`') {
                if (c == '/' && regexMayStart(js, last, lastAt, wordStart, wordEnd)) {
                    // A regular expression is skipped whole: /["'&<>]/ would open a string that
                    // never closes, and \/\// would read as a comment to the end of the line,
                    // which in a minified script is the rest of the file.
                    int end = regexEnd(js, i);
                    if (end > 0) {
                        i = end;
                        last = ')';
                        lastAt = end - 1;
                        continue;
                    }
                }
                if (!Character.isWhitespace(c)) {
                    if (Character.isJavaIdentifierPart(c)) {
                        if (wordEnd != i - 1) {
                            wordStart = i;
                        }
                        wordEnd = i;
                    }
                    last = c;
                    lastAt = i;
                }
                i++;
                continue;
            }
            last = c;
            lastAt = i;
            int startOfContent = i + 1;
            int j = startOfContent;
            boolean closed = false;
            while (j < n) {
                char d = js.charAt(j);
                if (d == '\\') {
                    j += 2;
                    continue;
                }
                if (d == c) {
                    closed = true;
                    break;
                }
                if ((d == '\n' || d == '\r') && c != '`') {
                    break;
                }
                j++;
            }
            int endOfContent = Math.min(j, n);
            if (closed && endOfContent - startOfContent > MAX_LITERAL) {
                longLiterals++;
            }
            if (closed && endOfContent - startOfContent <= MAX_LITERAL) {
                String value = js.substring(startOfContent, endOfContent);
                String context = js.substring(Math.max(0, i - CONTEXT), i);
                int k = endOfContent + 1;
                while (k < n
                        && k - endOfContent < CONTEXT
                        && Character.isWhitespace(js.charAt(k))) {
                    k++;
                }
                // '/api/v1/exhibits/' + id: only the start of an address the script completes.
                boolean prefix = k < n && js.charAt(k) == '+';
                literal(base, value, context, c == '`', prefix, js, i, k, sink, seen);
            }
            i = Math.min(n, endOfContent + 1);
        }
        return longLiterals;
    }

    /** Words a regular expression may follow; after any other word a slash divides. */
    private static final Set<String> BEFORE_REGEX =
            Set.of(
                    "return",
                    "typeof",
                    "case",
                    "in",
                    "of",
                    "delete",
                    "void",
                    "throw",
                    "new",
                    "else",
                    "do",
                    "instanceof",
                    "yield",
                    "await");

    /** The longest regular expression literal skipped; a longer run is read as before. */
    private static final int MAX_REGEX = 4096;

    /**
     * Whether a slash here can open a regular expression: at the start, after an opening bracket, a
     * separator, an assignment, a logical operator or an arrow, or after a keyword such as {@code
     * return}. After a name, a number, a closing parenthesis, a string or an arithmetic operator it
     * divides: reading a division as an expression would skip the text up to the next slash, and
     * the strings in it.
     */
    private static boolean regexMayStart(
            String js, char last, int lastAt, int wordStart, int wordEnd) {
        if (last == 0 || "(,=:[!&|?{};".indexOf(last) >= 0) {
            return true;
        }
        if (last == '>') {
            return lastAt > 0 && js.charAt(lastAt - 1) == '=';
        }
        return Character.isJavaIdentifierPart(last)
                && wordStart >= 0
                && wordEnd >= wordStart
                && BEFORE_REGEX.contains(js.substring(wordStart, wordEnd + 1));
    }

    /**
     * The index after the regular expression literal that opens at {@code start} and its flags, or
     * -1 if none closes on the line (the slash divides after all).
     */
    private static int regexEnd(String js, int start) {
        int n = Math.min(js.length(), start + MAX_REGEX);
        boolean inClass = false;
        int j = start + 1;
        while (j < n) {
            char d = js.charAt(j);
            if (d == '\\') {
                j += 2;
                continue;
            }
            if (d == '\n' || d == '\r') {
                return -1;
            }
            if (inClass) {
                inClass = d != ']';
            } else if (d == '[') {
                inClass = true;
            } else if (d == '/') {
                j++;
                while (j < js.length() && Character.isLetter(js.charAt(j))) {
                    j++;
                }
                return j;
            }
            j++;
        }
        return -1;
    }

    /**
     * A template literal with its substitutions filled: {@code `/api/users/${id}/orders`} is {@code
     * /api/users/1/orders}, and {@code `${API}/users`} is {@code /users} (a substitution the
     * address starts with is the base the script keeps).
     *
     * @return the filled text, or {@code null} if a substitution does not close.
     */
    static String fillTemplate(String template) {
        StringBuilder out = new StringBuilder(template.length());
        int n = template.length();
        int i = 0;
        while (i < n) {
            if (!template.startsWith("${", i)) {
                out.append(template.charAt(i++));
                continue;
            }
            int depth = 0;
            int j = i + 1;
            while (j < n) {
                char c = template.charAt(j);
                if (c == '{') {
                    depth++;
                } else if (c == '}' && --depth == 0) {
                    break;
                }
                j++;
            }
            if (j >= n) {
                return null;
            }
            i = j + 1;
            if (out.length() == 0 && i < n && template.charAt(i) == '/') {
                continue;
            }
            out.append('1');
        }
        return out.toString();
    }

    private static void literal(
            CanonicalUrl base,
            String value,
            String context,
            boolean template,
            boolean prefix,
            String js,
            int start,
            int after,
            DiscoverySource.Sink sink,
            Set<String> seen) {
        if (template && value.contains("${")) {
            // An address the script completes with its own values: fetch(`/api/users/${id}`).
            // It was dropped. Where a call asks for it, it is read with each value filled in:
            // the route exists whatever the value, and a parameter in a path is attack surface.
            String filled = fillTemplate(value);
            if (filled == null
                    || prefix
                    || !PATHLIKE.matcher(filled).matches()
                    || filled.startsWith("//")
                    || !(CALL_CONTEXT.matcher(context).find()
                            || XHR_CONTEXT.matcher(context).find())) {
                return;
            }
            value = filled;
        }
        if (prefix) {
            if (PATHLIKE.matcher(value).matches() && !value.startsWith("//") && seen.add(value)) {
                sink.note(base, value, "GET", Lead.SOURCE_JS, "address completed by the script");
            }
            return;
        }
        Matcher m = CALL_CONTEXT.matcher(context);
        if (m.find()) {
            String method = m.group(1) != null ? m.group(1) : m.group(2);
            String up = method == null ? "GET" : method.toUpperCase(Locale.ROOT);
            if (OPTIONS_CALL.matcher(context).find()) {
                // fetch, axios and $.ajax read unless the options after the address say otherwise.
                String named = argumentMethod(js, after, AJAX_CALL.matcher(context).find());
                up = named == null ? "GET" : named;
            }
            report(base, value, reads(up) ? "GET" : up, sink, seen);
            return;
        }
        m = XHR_CONTEXT.matcher(context);
        if (m.find()) {
            report(base, value, m.group(1).toUpperCase(Locale.ROOT), sink, seen);
            return;
        }
        if (ASSIGN_CONTEXT.matcher(context).find()) {
            report(base, value, "GET", sink, seen);
            return;
        }
        if (HREF_CONTEXT.matcher(context).find()
                && (PATHLIKE.matcher(value).matches() || RELATIVE.matcher(value).matches())
                && !value.startsWith("//")) {
            // Relative values too: link.href = 'lamp-room' resolves against the page.
            report(base, value, "GET", sink, seen);
            return;
        }
        if (PATHLIKE.matcher(value).matches() && !value.startsWith("//")) {
            String method = "GET";
            if (URL_KEY.matcher(context).find()) {
                // $.ajax({url: '/x', type: 'POST'}), axios({url: '/x', method: 'delete'}).
                int brace = enclosingBrace(js, start - 1);
                String named =
                        brace < 0
                                ? UNKNOWN
                                : objectMethod(
                                        js,
                                        brace,
                                        Math.min(js.length(), start + OPTIONS_WINDOW),
                                        true);
                method = named == null || reads(named) ? "GET" : named;
            }
            report(base, value, method, sink, seen);
        }
    }

    private static boolean reads(String method) {
        return "GET".equals(method)
                || "GETJSON".equals(method)
                || "HEAD".equals(method)
                || "OPTIONS".equals(method);
    }

    /**
     * The method the options after a call's address name: {@code null} when there are none or they
     * name no method (the call reads), {@link #UNKNOWN} when they are not an object the script
     * shows here or its method is not a literal.
     *
     * @param after the first position after the address and the blanks that follow it.
     */
    private static String argumentMethod(String js, int after, boolean ajax) {
        int n = js.length();
        if (after >= n || js.charAt(after) != ',') {
            return null;
        }
        int p = skipBlanks(js, after + 1, Math.min(n, after + 1 + CONTEXT));
        if (p >= n || js.charAt(p) == ')') {
            return null;
        }
        if (js.charAt(p) != '{') {
            return UNKNOWN;
        }
        return objectMethod(js, p, Math.min(n, p + OPTIONS_WINDOW), ajax);
    }

    /** The opening brace of the object literal that holds the position, or -1. */
    private static int enclosingBrace(String js, int from) {
        int depth = 0;
        int stop = Math.max(0, from - OPTIONS_WINDOW);
        for (int i = from; i >= stop; i--) {
            char c = js.charAt(i);
            if (c == '}' || c == ']' || c == ')') {
                depth++;
            } else if (c == '{' || c == '[' || c == '(') {
                if (depth == 0) {
                    return c == '{' ? i : -1;
                }
                depth--;
            }
        }
        return -1;
    }

    /**
     * The method an object literal names in its own {@code method} property (or {@code type}, as
     * jQuery calls it): {@code null} when it names none, {@link #UNKNOWN} when the value is not a
     * string literal, when the object spreads another one in and names none itself, or when it does
     * not end before {@code end}. One linear pass; nested objects, calls and strings are stepped
     * over.
     */
    private static String objectMethod(String js, int brace, int end, boolean typeKey) {
        int depth = 0;
        boolean key = false;
        boolean spread = false;
        String found = null;
        int i = brace;
        while (i < end) {
            char c = js.charAt(i);
            if (c == '\'' || c == '"' || c == '`') {
                int close = closing(js, i, end);
                if (close < 0) {
                    return UNKNOWN;
                }
                if (depth == 1 && key && isMethodKey(js.substring(i + 1, close), typeKey)) {
                    int colon = skipBlanks(js, close + 1, end);
                    if (colon < end && js.charAt(colon) == ':') {
                        String v = methodValue(js, colon + 1, end);
                        if (UNKNOWN.equals(v)) {
                            return UNKNOWN;
                        }
                        found = v != null ? v : found;
                    }
                }
                key = false;
                i = close + 1;
                continue;
            }
            if (c == '/' && i + 1 < end && js.charAt(i + 1) == '/') {
                int line = js.indexOf('\n', i);
                i = line < 0 ? end : line + 1;
                continue;
            }
            if (c == '/' && i + 1 < end && js.charAt(i + 1) == '*') {
                int close = js.indexOf("*/", i + 2);
                i = close < 0 ? end : close + 2;
                continue;
            }
            if (c == '{' || c == '[' || c == '(') {
                depth++;
                key = depth == 1;
                i++;
                continue;
            }
            if (c == '}' || c == ']' || c == ')') {
                depth--;
                if (depth <= 0) {
                    return spread && found == null ? UNKNOWN : found;
                }
                key = false;
                i++;
                continue;
            }
            if (depth == 1) {
                if (c == ',') {
                    key = true;
                    i++;
                    continue;
                }
                if (key && js.startsWith("...", i)) {
                    spread = true;
                    key = false;
                    i += 3;
                    continue;
                }
                if (key && Character.isJavaIdentifierStart(c)) {
                    int j = i;
                    while (j < end && Character.isJavaIdentifierPart(js.charAt(j))) {
                        j++;
                    }
                    if (isMethodKey(js.substring(i, j), typeKey)) {
                        int colon = skipBlanks(js, j, end);
                        if (colon >= end || js.charAt(colon) != ':') {
                            // {method}, or method() {...}: set where this pass does not read.
                            return UNKNOWN;
                        }
                        String v = methodValue(js, colon + 1, end);
                        if (UNKNOWN.equals(v)) {
                            return UNKNOWN;
                        }
                        found = v != null ? v : found;
                    }
                    key = false;
                    i = j;
                    continue;
                }
                if (!Character.isWhitespace(c)) {
                    key = false;
                }
            }
            i++;
        }
        return UNKNOWN;
    }

    private static boolean isMethodKey(String name, boolean typeKey) {
        return "method".equals(name) || (typeKey && "type".equals(name));
    }

    /**
     * The HTTP method a property's value names; {@code null} for a string that is no method (a
     * {@code type: 'json'} of something else), {@link #UNKNOWN} for anything but a string literal.
     */
    private static String methodValue(String js, int from, int end) {
        int p = skipBlanks(js, from, end);
        if (p >= end) {
            return UNKNOWN;
        }
        char q = js.charAt(p);
        if (q != '\'' && q != '"' && q != '`') {
            return UNKNOWN;
        }
        int close = closing(js, p, end);
        if (close < 0) {
            return UNKNOWN;
        }
        String value = js.substring(p + 1, close);
        if (q == '`' && value.contains("${")) {
            return UNKNOWN;
        }
        String up = value.trim().toUpperCase(Locale.ROOT);
        return METHODS.contains(up) ? up : null;
    }

    /** The index of the quote that closes the string starting at {@code open}, or -1. */
    private static int closing(String js, int open, int end) {
        char q = js.charAt(open);
        int j = open + 1;
        while (j < end) {
            char d = js.charAt(j);
            if (d == '\\') {
                j += 2;
                continue;
            }
            if (d == q) {
                return j;
            }
            if ((d == '\n' || d == '\r') && q != '`') {
                return -1;
            }
            j++;
        }
        return -1;
    }

    private static int skipBlanks(String js, int from, int end) {
        int p = from;
        while (p < end && Character.isWhitespace(js.charAt(p))) {
            p++;
        }
        return p;
    }

    private static void report(
            CanonicalUrl base,
            String url,
            String method,
            DiscoverySource.Sink sink,
            Set<String> seen) {
        if (url == null || url.isEmpty() || url.contains("${") || url.length() > MAX_LITERAL) {
            return;
        }
        if (!seen.add(url)) {
            return;
        }
        if (GRAPHQL.matcher(url).find()) {
            sink.note(base, url, "POST", Lead.SOURCE_JS, "graphql endpoint");
            return;
        }
        if ("GET".equals(method)) {
            sink.link(base, url, Lead.SOURCE_JS, "", "");
        } else if (UNKNOWN.equals(method)) {
            sink.note(
                    base,
                    url,
                    method,
                    Lead.SOURCE_JS,
                    "api call not made (its method is set where the script was not read)");
        } else {
            sink.note(base, url, method, Lead.SOURCE_JS, "api call not made (" + method + ")");
        }
    }
}
