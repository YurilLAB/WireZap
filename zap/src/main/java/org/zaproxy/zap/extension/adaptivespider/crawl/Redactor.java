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

import java.util.List;
import java.util.Locale;
import java.util.Set;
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

    /** {@code name=value} in a query or a form body. */
    private static final Pattern PAIR = Pattern.compile("(^|[?&;])([^=&;?#\\s]+)=([^&;#\\s]*)");

    /** A path parameter, {@code ;name=value}: its value ends at the next parameter or segment. */
    private static final Pattern PATH_PARAM = Pattern.compile("(;)([^=;/?#\\s]+)=([^;/?#\\s]*)");

    /** A string or number value of a JSON member. */
    private static final Pattern JSON_MEMBER =
            Pattern.compile(
                    "\"((?:[^\"\\\\]|\\\\.)*)\"(\\s*:\\s*)(\"(?:[^\"\\\\]|\\\\.)*\"|-?\\d[\\d.eE+-]*)");

    /** A part of a multipart body: its name and its value. */
    private static final Pattern MULTIPART_PART =
            Pattern.compile(
                    "(Content-Disposition:[^\\r\\n]*\\bname=\"([^\"]*)\"[^\\r\\n]*\\r?\\n"
                            + "(?:[^\\r\\n]+\\r?\\n)*\\r?\\n)(.*?)(\\r?\\n--)",
                    Pattern.CASE_INSENSITIVE | Pattern.DOTALL);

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
            String w = words.get(i);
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

    /** A URL, or text holding URLs, with the values of secret parameters and tokens masked. */
    static String url(String url) {
        if (url == null || url.isEmpty()) {
            return url;
        }
        // The path and the query apart: a path parameter's value ends at the query.
        int query = url.indexOf('?');
        String path = query < 0 ? url : url.substring(0, query);
        String rest = query < 0 ? "" : url.substring(query);
        path = mask(PATH_PARAM.matcher(path));
        path =
                PATH_SECRET
                        .matcher(path)
                        .replaceAll(m -> Matcher.quoteReplacement(m.group(1) + MASK));
        return jwts(path + pairs(rest));
    }

    /** A request body, by its media type, with the values of secret fields masked. */
    static String body(String contentType, String body) {
        if (body == null || body.isEmpty()) {
            return body;
        }
        String type = contentType == null ? "" : contentType.toLowerCase(Locale.ROOT);
        String masked;
        if (type.contains("json")) {
            masked = json(body);
        } else if (type.contains("multipart/")) {
            masked = multipart(body);
        } else if (type.contains("x-www-form-urlencoded")) {
            masked = pairs(body);
        } else {
            masked = body;
        }
        return jwts(masked);
    }

    private static String pairs(String s) {
        return mask(PAIR.matcher(s));
    }

    /** Masks the value (group 3) of each match whose name (group 2) holds a secret. */
    private static String mask(Matcher m) {
        StringBuilder out = new StringBuilder();
        while (m.find()) {
            String name = RiskClassifier.percentDecoded(m.group(2));
            String value = m.group(3);
            String replacement =
                    m.group(1)
                            + m.group(2)
                            + "="
                            + (!value.isEmpty() && isSecretName(name) ? MASK : value);
            m.appendReplacement(out, Matcher.quoteReplacement(replacement));
        }
        m.appendTail(out);
        return out.toString();
    }

    private static String json(String body) {
        Matcher m = JSON_MEMBER.matcher(body);
        StringBuilder out = new StringBuilder();
        while (m.find()) {
            String value = m.group(3);
            String replacement =
                    isSecretName(m.group(1)) && !value.equals("\"\"")
                            ? "\"" + m.group(1) + "\"" + m.group(2) + "\"" + MASK + "\""
                            : m.group();
            m.appendReplacement(out, Matcher.quoteReplacement(replacement));
        }
        m.appendTail(out);
        return out.toString();
    }

    private static String multipart(String body) {
        Matcher m = MULTIPART_PART.matcher(body);
        StringBuilder out = new StringBuilder();
        while (m.find()) {
            String replacement =
                    isSecretName(m.group(2)) && !m.group(3).isEmpty()
                            ? m.group(1) + MASK + m.group(4)
                            : m.group();
            m.appendReplacement(out, Matcher.quoteReplacement(replacement));
        }
        m.appendTail(out);
        return out.toString();
    }

    private static String jwts(String s) {
        return JWT.matcher(s).replaceAll(MASK);
    }
}
