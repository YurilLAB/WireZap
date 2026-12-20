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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import com.code_intelligence.jazzer.junit.FuzzTest;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.zaproxy.zap.testutils.FuzzBudget;

/**
 * What the Adaptive Spider reads from a site: scripts, pages, addresses, JSON and the constraints
 * of form fields. A site decides all of it. Each test states what must hold for any input, not only
 * that nothing throws.
 */
class SpiderInputFuzzTest {

    /** The most characters of one input: a few kilobytes reach every branch of these readers. */
    private static final int MAX_CHARS = 4096;

    private static final CanonicalUrl PAGE = page("http://site.test/dir/page?x=1");
    private static final RiskClassifier ANY = new RiskClassifier();
    private static final RiskClassifier READ_ONLY = new RiskClassifier(ActionPolicy.DEFAULT);

    private static final List<String> METHODS =
            List.of("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "get", "");

    private static CanonicalUrl page(String url) {
        try {
            return new Canonicalizer().canonicalize(url);
        } catch (Canonicalizer.RejectedUrlException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String text(FuzzedDataProvider data) {
        String s = data.consumeRemainingAsString();
        return s.length() > MAX_CHARS ? s.substring(0, MAX_CHARS) : s;
    }

    private static DiscoverySource.Sink collect(List<String> found) {
        return new DiscoverySource.Sink() {
            @Override
            public void link(
                    CanonicalUrl base,
                    String reference,
                    String source,
                    String text,
                    String labels) {
                found.add(reference);
            }

            @Override
            public void form(CanonicalUrl base, FormModel form, String source) {}

            @Override
            public void note(
                    CanonicalUrl base,
                    String reference,
                    String method,
                    String source,
                    String reason) {
                found.add(reference);
            }
        };
    }

    /** A script is read in bounded time, and what it reports are addresses it holds. */
    @FuzzTest(maxDuration = "30s")
    void scripts(FuzzedDataProvider data) {
        String js = text(data);
        List<String> found = new ArrayList<>();
        FuzzBudget.run("reading a script", () -> JsExtractor.extract(PAGE, js, collect(found)));
        for (String reference : found) {
            assertNotNull(reference);
            assertFalse(reference.isBlank(), "a blank address was reported");
            // Read from the script, or a template of it with its substitutions filled in: never
            // longer than the script.
            assertTrue(reference.length() <= js.length(), reference);
        }
    }

    /** A page is parsed in bounded time, and holds no more forms than it opens. */
    @FuzzTest(maxDuration = "30s")
    void pages(FuzzedDataProvider data) {
        String html = text(data);
        HtmlPage page = FuzzBudget.within("parsing a page", () -> HtmlPage.parse(html));
        int opened = 0;
        String lower = html.toLowerCase(Locale.ROOT);
        for (int i = lower.indexOf("<form"); i >= 0; i = lower.indexOf("<form", i + 1)) {
            opened++;
        }
        assertTrue(page.getForms().size() <= opened, "more forms than <form tags");
        for (HtmlPage.PageForm form : page.getForms()) {
            String method = form.form().getMethod();
            assertTrue("GET".equals(method) || "POST".equals(method), method);
            for (FormModel.Submit submit : form.form().getSubmits()) {
                String sent = form.form().methodFor(submit);
                assertTrue("GET".equals(sent) || "POST".equals(sent), sent);
            }
        }
    }

    /**
     * A canonical address is a fixed point: read again, it is the same address with the same key.
     * Otherwise one page is crawled under two keys, or a link the crawl recorded cannot be sent.
     */
    @FuzzTest(maxDuration = "30s")
    void addresses(FuzzedDataProvider data) {
        boolean relative = data.consumeBoolean();
        String reference = text(data);
        Canonicalizer canonicalizer = new Canonicalizer();
        CanonicalUrl first;
        try {
            first =
                    FuzzBudget.within(
                            "reading an address",
                            () -> {
                                try {
                                    return relative
                                            ? canonicalizer.resolve(PAGE, reference)
                                            : canonicalizer.canonicalize(reference);
                                } catch (Canonicalizer.RejectedUrlException e) {
                                    return null;
                                }
                            });
        } catch (IllegalArgumentException e) {
            throw new AssertionError("not rejected, but failed: " + e, e);
        }
        if (first == null) {
            return;
        }
        String scheme = first.getScheme();
        assertTrue("http".equals(scheme) || "https".equals(scheme), scheme);
        assertFalse(first.getHost().isEmpty(), "no host: " + first);
        String written = first.toString();
        CanonicalUrl again;
        try {
            again = new Canonicalizer().canonicalize(written);
        } catch (Canonicalizer.RejectedUrlException e) {
            if (written.length() > Canonicalizer.MAX_REFERENCE_LENGTH) {
                // Escaping made it longer than any link the crawl reads.
                return;
            }
            throw new AssertionError(
                    "the canonical address " + written + " is rejected: " + e.getMessage(), e);
        }
        assertEquals(written, again.toString(), "read again");
        assertEquals(first.getDedupKey(), again.getDedupKey(), "key of " + written);
    }

    /**
     * The spider's JSON reader reads what a writer wrote, whatever the spacing and escapes, and
     * rejects what it cannot read with the one exception it declares.
     */
    @FuzzTest(maxDuration = "30s")
    void json(FuzzedDataProvider data) {
        if (data.consumeBoolean()) {
            Object expected = value(data, 0);
            StringBuilder written = new StringBuilder();
            write(written, expected, data);
            Object read;
            try {
                read = Json.parse(written.toString());
            } catch (IllegalArgumentException e) {
                throw new AssertionError("valid JSON rejected: " + written + " (" + e + ")", e);
            }
            assertEquals(expected, read, written.toString());
            return;
        }
        String text = text(data);
        Object read;
        try {
            read = FuzzBudget.within("reading JSON", () -> Json.parse(text));
        } catch (IllegalArgumentException e) {
            return;
        }
        // What was read is a value the writer can write, and reads back the same.
        assertEquals(read, Json.parse(Json.write(read)), text);
    }

    /** A field's constraints are applied in bounded time, and a length limit holds. */
    @FuzzTest(maxDuration = "30s")
    void fieldConstraints(FuzzedDataProvider data) {
        Map<String, String> attributes = new HashMap<>();
        if (data.consumeBoolean()) {
            attributes.put("maxlength", limit(data));
        }
        if (data.consumeBoolean()) {
            attributes.put("minlength", limit(data));
        }
        String candidate = data.consumeString(64);
        attributes.put("pattern", data.consumeRemainingAsString());
        FormModel.Field field =
                new FormModel.Field("input", "text", "f", "", false, false, attributes, List.of());
        String value =
                FuzzBudget.within("filling a field", () -> FormFiller.constrain(field, candidate));
        assertNotNull(value);
        String max = attributes.getOrDefault("maxlength", "");
        int limit;
        try {
            limit = max.isEmpty() ? -1 : Integer.parseInt(max);
        } catch (NumberFormatException e) {
            limit = -1;
        }
        if (limit >= 0) {
            assertTrue(value.length() <= limit, value.length() + " > maxlength " + limit);
        }
    }

    private static String limit(FuzzedDataProvider data) {
        return data.consumeBoolean()
                ? Integer.toString(data.consumeInt(-3, 600))
                : data.consumeString(12);
    }

    /**
     * The class of a request does not depend on the policy or on what the classifier saw before,
     * and an action that is never sent is never allowed, under any policy.
     */
    @FuzzTest(maxDuration = "30s")
    void classification(FuzzedDataProvider data) {
        String method = data.pickValue(METHODS);
        String text = data.consumeString(64);
        String labels = data.consumeString(64);
        boolean form = data.consumeBoolean();
        String input = text(data);
        if (form) {
            HtmlPage page = FuzzBudget.within("parsing a form", () -> HtmlPage.parse(input));
            for (HtmlPage.PageForm pageForm : page.getForms()) {
                FormModel model = pageForm.form();
                CanonicalUrl action;
                try {
                    action = new Canonicalizer().resolve(PAGE, model.getAction());
                } catch (Canonicalizer.RejectedUrlException e) {
                    continue;
                }
                List<FormModel.Submit> submits = new ArrayList<>(model.getSubmits());
                submits.add(null);
                for (FormModel.Submit submit : submits) {
                    check(
                            ANY.classifyForm(model, action, submit),
                            READ_ONLY.classifyForm(model, action, submit),
                            new RiskClassifier().classifyForm(model, action, submit),
                            input);
                }
            }
            return;
        }
        CanonicalUrl url;
        try {
            url = new Canonicalizer().resolve(PAGE, input);
        } catch (Canonicalizer.RejectedUrlException e) {
            return;
        }
        check(
                FuzzBudget.within(
                        "classifying a link", () -> ANY.classifyLink(method, url, text, labels)),
                READ_ONLY.classifyLink(method, url, text, labels),
                new RiskClassifier().classifyLink(method, url, text, labels),
                url.toString());
    }

    private static void check(
            RiskClassifier.Verdict any,
            RiskClassifier.Verdict readOnly,
            RiskClassifier.Verdict fresh,
            String input) {
        assertEquals(any.riskClass(), fresh.riskClass(), "a classifier remembered: " + input);
        assertEquals(any.riskClass(), readOnly.riskClass(), "the policy changed the class");
        if (!any.riskClass().isAllowed()) {
            assertFalse(any.allowed(), any.riskClass() + " allowed: " + input);
            assertFalse(readOnly.allowed(), any.riskClass() + " allowed read-only: " + input);
        }
        if (readOnly.allowed()) {
            assertTrue(any.allowed(), "read-only allows what changes may not: " + input);
            assertFalse(
                    readOnly.riskClass().isMutating(),
                    "read-only allows " + readOnly.riskClass() + ": " + input);
        }
    }

    // ---------------------------------------------------------------- an independent JSON writer

    private static final String TRICKY =
            "\"\\/\b\f\n\r\t\u0000\u001f\u007f\u2028\u00e9\ud83d\ude00";

    private static Object value(FuzzedDataProvider data, int depth) {
        int kind = data.consumeInt(0, depth >= 8 ? 4 : 6);
        switch (kind) {
            case 0:
                return null;
            case 1:
                return data.consumeBoolean();
            case 2:
                return data.consumeLong();
            case 3:
                double d = data.consumeRegularDouble();
                // Written as Java writes it; -0.0 is read as 0.0 or -0.0, either is fine.
                return d == 0 ? 0.5 : d;
            case 4:
                return string(data);
            case 5:
                List<Object> list = new ArrayList<>();
                for (int i = data.consumeInt(0, 4); i > 0; i--) {
                    list.add(value(data, depth + 1));
                }
                return list;
            default:
                Map<String, Object> map = new LinkedHashMap<>();
                for (int i = data.consumeInt(0, 4); i > 0; i--) {
                    map.put(string(data), value(data, depth + 1));
                }
                return map;
        }
    }

    private static String string(FuzzedDataProvider data) {
        StringBuilder sb = new StringBuilder(data.consumeString(12));
        if (data.consumeBoolean()) {
            sb.append(TRICKY.charAt(data.consumeInt(0, TRICKY.length() - 1)));
        }
        return sb.toString();
    }

    private static void write(StringBuilder sb, Object v, FuzzedDataProvider data) {
        space(sb, data);
        if (v == null || v instanceof Boolean || v instanceof Long) {
            sb.append(v);
        } else if (v instanceof Double) {
            sb.append(v);
        } else if (v instanceof String) {
            quote(sb, (String) v, data);
        } else if (v instanceof List) {
            sb.append('[');
            boolean first = true;
            for (Object o : (List<?>) v) {
                if (!first) {
                    sb.append(',');
                }
                first = false;
                write(sb, o, data);
            }
            space(sb, data);
            sb.append(']');
        } else {
            sb.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {
                if (!first) {
                    sb.append(',');
                }
                first = false;
                space(sb, data);
                quote(sb, (String) e.getKey(), data);
                space(sb, data);
                sb.append(':');
                write(sb, e.getValue(), data);
            }
            space(sb, data);
            sb.append('}');
        }
        space(sb, data);
    }

    private static void space(StringBuilder sb, FuzzedDataProvider data) {
        if (data.remainingBytes() > 0 && data.consumeInt(0, 3) == 0) {
            sb.append(data.pickValue(List.of(" ", "\t", "\n", "\r\n", "  ")));
        }
    }

    private static void quote(StringBuilder sb, String s, FuzzedDataProvider data) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean escape = c < 0x20 || c == '"' || c == '\\' || data.consumeInt(0, 7) == 0;
            if (!escape) {
                sb.append(c);
            } else if (c == '"' || c == '\\' || c == '/') {
                sb.append('\\').append(c);
            } else if (c == '\n' && data.consumeBoolean()) {
                sb.append("\\n");
            } else if (c == '\t' && data.consumeBoolean()) {
                sb.append("\\t");
            } else {
                String hex = String.format("%04x", (int) c);
                sb.append("\\u").append(data.consumeBoolean() ? hex : hex.toUpperCase(Locale.ROOT));
            }
        }
        sb.append('"');
    }
}
