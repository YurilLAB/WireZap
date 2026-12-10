/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The ZAP Development Team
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
 * substitutions are skipped. Source maps are fetched (if in scope). Non-GET calls are listed.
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
                i++;
                continue;
            }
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
                literal(base, value, context, c == '`', prefix, sink, seen);
            }
            i = Math.min(n, endOfContent + 1);
        }
        return longLiterals;
    }

    private static void literal(
            CanonicalUrl base,
            String value,
            String context,
            boolean template,
            boolean prefix,
            DiscoverySource.Sink sink,
            Set<String> seen) {
        if (template && value.contains("${")) {
            return;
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
            boolean read =
                    "GET".equals(up)
                            || "GETJSON".equals(up)
                            || "HEAD".equals(up)
                            || "OPTIONS".equals(up)
                            || "AJAX".equals(up)
                            || "REQUEST".equals(up);
            report(base, value, read ? "GET" : up, sink, seen);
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
            report(base, value, "GET", sink, seen);
        }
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
        } else {
            sink.note(base, url, method, Lead.SOURCE_JS, "api call not made (" + method + ")");
        }
    }
}
