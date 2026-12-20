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

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Fills forms with deterministic values (rule 8): chosen by field type, name and constraints, with
 * randomness only from the seed. Hidden fields keep the value as served; password fields are never
 * filled (the crawl does not submit forms with passwords: identities sign in through ZAP).
 */
public final class FormFiller {

    private static final Pattern PLACEHOLDER_OPTION =
            Pattern.compile("(?i)^\\s*(-+.*|select.*|choose.*|please.*|pick.*|none|\\s*)$");

    /**
     * @param form the form as just served.
     * @param submit the submit control to use, or {@code null}.
     * @param seed the crawl seed.
     * @param attempt 0 for the first submission, 1 for the retry after a rejection.
     * @return the parameters to send, in form order.
     */
    /**
     * The retry after a rejection: only the fields the answer marked invalid (aria-invalid, an
     * error or invalid class) get other values; the rest keep the first attempt's. With none
     * marked, every field gets its alternative.
     */
    public List<CanonicalUrl.Param> fill(
            FormModel form,
            FormModel.Submit submit,
            long seed,
            int attempt,
            java.util.Set<String> implicated) {
        if (attempt == 0 || implicated == null || implicated.isEmpty()) {
            return fill(form, submit, seed, attempt);
        }
        List<CanonicalUrl.Param> first = fill(form, submit, seed, 0);
        List<CanonicalUrl.Param> other = fill(form, submit, seed, attempt);
        List<CanonicalUrl.Param> out = new ArrayList<>();
        for (CanonicalUrl.Param p : first) {
            if (!implicated.contains(p.name())) {
                out.add(p);
                continue;
            }
            for (CanonicalUrl.Param o : other) {
                if (o.name().equals(p.name())) {
                    out.add(o);
                    break;
                }
            }
        }
        confirmFields(form, out);
        return out;
    }

    /** The fields an answer marks invalid: aria-invalid="true", or an error/invalid class. */
    public static java.util.Set<String> implicated(FormModel form) {
        java.util.Set<String> names = new java.util.TreeSet<>();
        if (form == null) {
            return names;
        }
        for (FormModel.Field f : form.getFields()) {
            String aria = f.attribute("aria-invalid");
            String cls = f.attribute("class");
            if ("true".equalsIgnoreCase(aria)
                    || (cls != null
                            && cls.toLowerCase(Locale.ROOT).matches(".*(error|invalid).*"))) {
                names.add(f.name());
            }
        }
        return names;
    }

    public List<CanonicalUrl.Param> fill(
            FormModel form, FormModel.Submit submit, long seed, int attempt) {
        Random random =
                new Random(
                        seed ^ SimHash.hash64(form.signature()) ^ (0x9E3779B97F4A7C15L * attempt));
        List<CanonicalUrl.Param> params = new ArrayList<>();
        Map<String, List<FormModel.Field>> radios = new LinkedHashMap<>();
        for (FormModel.Field f : form.getFields()) {
            if (f.name().isEmpty() || f.attributes().containsKey("disabled")) {
                continue;
            }
            String type = f.type();
            switch (type) {
                case "hidden":
                    params.add(new CanonicalUrl.Param(f.name(), f.value()));
                    break;
                case "password":
                    // Never filled: forms with passwords are not submitted by the crawl.
                    break;
                case "checkbox":
                    if (f.required() || f.checked() || attempt > 0) {
                        params.add(
                                new CanonicalUrl.Param(
                                        f.name(), f.value().isEmpty() ? "on" : f.value()));
                    }
                    break;
                case "radio":
                    radios.computeIfAbsent(f.name(), k -> new ArrayList<>()).add(f);
                    break;
                case "file":
                    params.add(new CanonicalUrl.Param(f.name(), ""));
                    break;
                case "select":
                    String option = select(f, attempt);
                    if (option != null) {
                        params.add(new CanonicalUrl.Param(f.name(), option));
                    }
                    break;
                default:
                    params.add(new CanonicalUrl.Param(f.name(), value(f, random, attempt)));
                    break;
            }
        }
        confirmFields(form, params);
        for (Map.Entry<String, List<FormModel.Field>> e : radios.entrySet()) {
            List<FormModel.Field> group = e.getValue();
            FormModel.Field chosen = group.get(0);
            for (FormModel.Field r : group) {
                if (r.checked()) {
                    chosen = r;
                }
            }
            if (attempt > 0 && group.size() > 1) {
                chosen = group.get(1);
            }
            params.add(
                    new CanonicalUrl.Param(
                            e.getKey(), chosen.value().isEmpty() ? "on" : chosen.value()));
        }
        if (submit != null && !submit.name().isEmpty()) {
            params.add(new CanonicalUrl.Param(submit.name(), submit.value()));
        }
        return params;
    }

    private static final Pattern CONFIRM_SUFFIX =
            Pattern.compile(
                    "(?i)^(.*?)[-_.\\[\\]]*(confirm(ation|ed)?|repeat(ed)?|verify|verification|again|retype|check|2)\\]?$");
    static final int MAX_NAME_FOR_PATTERNS = 256;
    private static final Pattern CONFIRM_PREFIX =
            Pattern.compile("(?i)^(confirm|repeat|verify|retype)[-_.]*(.+)$");

    /** Field types whose value the user does not type: they have no confirm field. */
    private static final Set<String> NOT_TYPED =
            Set.of(
                    "hidden",
                    "checkbox",
                    "radio",
                    "select",
                    "file",
                    "submit",
                    "button",
                    "image",
                    "reset");

    /**
     * A confirm field (email_confirm, confirmEmail, password2, repeat_email ...) of the same type
     * as an earlier field it names gets that field's value: forms refuse differing pairs. Only
     * fields a user types into are paired.
     */
    static void confirmFields(FormModel form, List<CanonicalUrl.Param> params) {
        List<FormModel.Field> fields = form.getFields();
        for (int i = 1; i < fields.size(); i++) {
            FormModel.Field f = fields.get(i);
            if (NOT_TYPED.contains(f.type())) {
                // __VIEWSTATE2, id2, agree2: served values and choices, not a repeated entry.
                continue;
            }
            String stem = confirmStem(f.name());
            if (stem == null || stem.isEmpty()) {
                continue;
            }
            for (int j = 0; j < i; j++) {
                FormModel.Field partner = fields.get(j);
                if (!partner.type().equals(f.type())
                        || !normalise(partner.name()).equals(normalise(stem))) {
                    continue;
                }
                String value = null;
                for (CanonicalUrl.Param p : params) {
                    if (p.name().equals(partner.name())) {
                        value = p.value();
                    }
                }
                if (value == null) {
                    break;
                }
                for (int k = 0; k < params.size(); k++) {
                    if (params.get(k).name().equals(f.name())) {
                        params.set(k, new CanonicalUrl.Param(f.name(), value));
                    }
                }
                break;
            }
        }
    }

    static String confirmStem(String name) {
        if (name.length() > MAX_NAME_FOR_PATTERNS) {
            // The patterns are quadratic on long runs of separators: such names have no partner.
            return null;
        }
        java.util.regex.Matcher m = CONFIRM_SUFFIX.matcher(name);
        if (m.matches() && !m.group(1).isEmpty()) {
            return m.group(1);
        }
        m = CONFIRM_PREFIX.matcher(name);
        if (m.matches()) {
            return m.group(2);
        }
        return null;
    }

    private static String normalise(String name) {
        return name.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]", "");
    }

    /** An option a user would choose: a value, and not "Choose ..." or "-- select --". */
    static boolean isRealOption(FormModel.Option o) {
        return !o.value().isEmpty()
                && (o.text().length() > MAX_NAME_FOR_PATTERNS
                        || !PLACEHOLDER_OPTION.matcher(o.text()).matches());
    }

    /**
     * The option to send: the selected one if it is a real, safe choice, else the first real safe
     * option; the retry takes another. An option whose own words are a forbidden class (delete,
     * logout, pay ...) is never chosen; with none left the field is not sent (the classifier skips
     * such a form).
     */
    private static String select(FormModel.Field f, int attempt) {
        List<String> real = new ArrayList<>();
        String selected = null;
        String firstSafe = null;
        for (FormModel.Option o : f.options()) {
            if (RiskClassifier.optionVerdict(o) != null) {
                continue;
            }
            if (firstSafe == null) {
                firstSafe = o.value();
            }
            if (isRealOption(o)) {
                real.add(o.value());
                if (o.selected() && selected == null) {
                    selected = o.value();
                }
            }
        }
        if (real.isEmpty()) {
            return firstSafe;
        }
        String first = selected != null ? selected : real.get(0);
        if (attempt == 0) {
            return first;
        }
        for (String v : real) {
            if (!v.equals(first)) {
                return v;
            }
        }
        return first;
    }

    String value(FormModel.Field f, Random random, int attempt) {
        String type = f.type();
        String name =
                (f.name() + " " + attr(f, "id") + " " + attr(f, "placeholder"))
                        .toLowerCase(Locale.ROOT);
        int n = 1000 + random.nextInt(9000);
        // The value a field was served with is sent back on the first attempt, as a user who
        // changes nothing sends it: a profile form must not replace the account's address.
        boolean served = attempt == 0 && !f.value().isEmpty();
        switch (type) {
            case "email":
                return constrain(f, served ? f.value() : "wz" + n + "@example.com");
            case "url":
                return constrain(f, served ? f.value() : "https://example.com/");
            case "tel":
                String generated = "555" + (1000000 + random.nextInt(8999999));
                return constrain(f, served ? f.value() : generated);
            case "number":
            case "range":
                return served && inRange(f, f.value()) ? f.value() : number(f, attempt);
            case "date":
                return served(f, served, SERVED_DATE, "2026-01-15");
            case "datetime-local":
                return served(f, served, SERVED_DATE_TIME, "2026-01-15T12:00");
            case "time":
                return served(f, served, SERVED_TIME, "12:00");
            case "month":
                return served(f, served, SERVED_MONTH, "2026-01");
            case "week":
                return served(f, served, SERVED_WEEK, "2026-W03");
            case "color":
                return served && SERVED_COLOR.matcher(f.value()).matches() ? f.value() : "#336699";
            default:
                break;
        }
        if (!f.value().isEmpty() && attempt == 0 && !"textarea".equals(type)) {
            return constrain(f, f.value());
        }
        String candidate;
        if (has(name, "email", "mail")) {
            candidate = "wz" + n + "@example.com";
        } else if (has(name, "phone", "tel", "mobile")) {
            candidate = "555" + (1000000 + random.nextInt(8999999));
        } else if (has(name, "zip", "postcode", "postal")) {
            candidate = "4870";
        } else if (has(name, "url", "website", "homepage")) {
            candidate = "https://example.com/";
        } else if (has(name, "age", "qty", "quantity", "amount", "count", "number", "num")) {
            candidate = attempt == 0 ? "1" : "2";
        } else if (has(name, "date", "dob", "birth")) {
            candidate = "2026-01-15";
        } else if (has(name, "city", "town")) {
            candidate = "Cairns";
        } else if (has(name, "country")) {
            candidate = "Australia";
        } else if (has(name, "state", "region")) {
            candidate = "QLD";
        } else if (has(name, "address", "street")) {
            candidate = "1 Test Street";
        } else if (has(name, "comment", "message", "body", "description", "text", "content")) {
            candidate = "WireZap test " + n;
        } else if (has(name, "search", "query", "q")) {
            candidate = "test";
        } else {
            candidate = (attempt == 0 ? "wirezap" : "zap") + n;
        }
        return constrain(f, candidate);
    }

    private static final Pattern SERVED_DATE = Pattern.compile("\\d{4}-\\d{2}-\\d{2}");
    private static final Pattern SERVED_TIME =
            Pattern.compile("\\d{2}:\\d{2}(?::\\d{2}(?:\\.\\d{1,3})?)?");
    private static final Pattern SERVED_DATE_TIME =
            Pattern.compile("\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}(?::\\d{2}(?:\\.\\d{1,3})?)?");
    private static final Pattern SERVED_MONTH = Pattern.compile("\\d{4}-\\d{2}");
    private static final Pattern SERVED_WEEK = Pattern.compile("\\d{4}-W\\d{2}");
    private static final Pattern SERVED_COLOR = Pattern.compile("#[0-9a-fA-F]{6}");

    /**
     * The value the field was served with, if it has the field type's format and lies within its
     * {@code min} and {@code max} (a browser sends no other); else the preferred value, bounded.
     */
    private static String served(
            FormModel.Field f, boolean served, Pattern format, String preferred) {
        if (served && format.matcher(f.value()).matches()) {
            String min = attr(f, "min");
            String max = attr(f, "max");
            if ((min.isEmpty() || f.value().compareTo(min) >= 0)
                    && (max.isEmpty() || f.value().compareTo(max) <= 0)) {
                return f.value();
            }
        }
        return bounded(f, preferred);
    }

    /** Whether the value is a number within the field's {@code min} and {@code max}. */
    private static boolean inRange(FormModel.Field f, String value) {
        BigDecimal d = decimal(value);
        if (d == null) {
            return false;
        }
        BigDecimal min = decimal(attr(f, "min"));
        BigDecimal max = decimal(attr(f, "max"));
        return (min == null || d.compareTo(min) >= 0) && (max == null || d.compareTo(max) <= 0);
    }

    private static String number(FormModel.Field f, int attempt) {
        BigDecimal min = decimal(attr(f, "min"));
        BigDecimal max = decimal(attr(f, "max"));
        BigDecimal step = decimal(attr(f, "step"));
        if (step == null || step.signum() <= 0) {
            step = BigDecimal.ONE;
        }
        BigDecimal v;
        if (min != null) {
            v = min.add(step.multiply(BigDecimal.valueOf(attempt)));
        } else if (max != null && max.compareTo(BigDecimal.ONE) < 0) {
            v = max;
        } else {
            v = BigDecimal.valueOf(1L + attempt);
        }
        if (max != null && v.compareTo(max) > 0) {
            v = max;
        }
        return v.stripTrailingZeros().toPlainString();
    }

    private static String bounded(FormModel.Field f, String preferred) {
        String min = attr(f, "min");
        String max = attr(f, "max");
        if (!min.isEmpty()) {
            return min;
        }
        if (!max.isEmpty() && preferred.compareTo(max) > 0) {
            return max;
        }
        return preferred;
    }

    /** Applies pattern, minlength and maxlength. */
    static String constrain(FormModel.Field f, String candidate) {
        // A page cannot make the filler build huge values: lengths are clamped.
        int min =
                Math.min(
                        PatternGenerator.MAX_LENGTH, Math.max(0, integer(attr(f, "minlength"), 0)));
        // As a browser reads it: a maxlength that is not a number of characters (-1, a common
        // way to write "no limit") is no limit. It emptied the value.
        int max = integer(attr(f, "maxlength"), Integer.MAX_VALUE);
        if (max < 0) {
            max = Integer.MAX_VALUE;
        }
        String pattern = attr(f, "pattern");
        if (pattern.length() > MAX_PATTERN || repetitionCost(pattern) > MAX_REPETITION) {
            pattern = "";
        }
        Pattern p = null;
        if (!pattern.isEmpty()) {
            try {
                p = Pattern.compile("^(?:" + pattern + ")$");
            } catch (PatternSyntaxException e) {
                p = null;
            }
        }
        List<String> options = new ArrayList<>();
        options.add(candidate);
        if (p != null) {
            String generated = PatternGenerator.generate(pattern);
            if (generated != null) {
                options.add(generated);
            }
        }
        options.add("1");
        options.add("12345");
        options.add("1234567890");
        options.add("test");
        options.add("Test123");
        for (String o : options) {
            String v = fit(o, min, max);
            if (p == null || matches(p, v)) {
                return v;
            }
        }
        return fit(candidate, min, max);
    }

    private static final int MAX_PATTERN = 1024;
    private static final int MAX_MATCH_STEPS = 100_000;

    /** The most times a pattern may ask for something nested to be repeated (see below). */
    static final long MAX_REPETITION = 100_000;

    /**
     * How many times a pattern can make the matcher repeat something that reads no character: the
     * largest product of the counts of nested repetitions, {@code ((x{20}){30}){40}} is 24,000. The
     * step budget of {@link #matches} counts characters read; a repetition of nothing, {@code
     * (?:(?:(?:){50000}){50000}){50000}}, reads none and would never end.
     */
    static long repetitionCost(String pattern) {
        long worst = 1;
        java.util.ArrayDeque<Long> outer = new java.util.ArrayDeque<>();
        // The largest cost inside the group being read, and the cost of the last atom.
        long inner = 1;
        long last = 1;
        int n = pattern.length();
        int i = 0;
        while (i < n) {
            char c = pattern.charAt(i);
            if (c == '\\') {
                if (i + 1 < n && pattern.charAt(i + 1) == 'Q') {
                    int end = pattern.indexOf("\\E", i + 2);
                    i = end < 0 ? n : end + 2;
                } else {
                    i += 2;
                }
                last = 1;
            } else if (c == '[') {
                // A class: to its closing bracket, over escapes and nested classes.
                int depth = 0;
                while (i < n) {
                    char k = pattern.charAt(i);
                    if (k == '\\') {
                        i++;
                    } else if (k == '[') {
                        depth++;
                    } else if (k == ']' && --depth <= 0) {
                        break;
                    }
                    i++;
                }
                i++;
                last = 1;
            } else if (c == '(') {
                outer.push(inner);
                inner = 1;
                last = 1;
                i++;
            } else if (c == ')') {
                last = inner;
                inner = Math.max(outer.isEmpty() ? 1 : outer.pop(), last);
                i++;
            } else if (c == '{') {
                int j = i + 1;
                long count = 0;
                while (j < n && Character.isDigit(pattern.charAt(j))) {
                    count = Math.min(MAX_REPETITION + 1, count * 10 + (pattern.charAt(j) - '0'));
                    j++;
                }
                if (j > i + 1 && j < n && (pattern.charAt(j) == '}' || pattern.charAt(j) == ',')) {
                    last = Math.min(MAX_REPETITION + 1, last * Math.max(1, count));
                    inner = Math.max(inner, last);
                    worst = Math.max(worst, last);
                    int end = pattern.indexOf('}', j);
                    i = end < 0 ? n : end + 1;
                } else {
                    last = 1;
                    i++;
                }
            } else {
                if (c != '?' && c != '*' && c != '+') {
                    last = 1;
                }
                i++;
            }
        }
        return worst;
    }

    /**
     * Matches a page-supplied pattern against a short value, with a step budget: a pattern that
     * backtracks catastrophically counts as no match instead of hanging the crawl.
     */
    static boolean matches(Pattern p, String value) {
        if (value.length() > PatternGenerator.MAX_LENGTH) {
            return false;
        }
        try {
            return p.matcher(new BudgetedChars(value, new int[] {MAX_MATCH_STEPS})).matches();
        } catch (BudgetExceeded | StackOverflowError e) {
            return false;
        }
    }

    private static final class BudgetExceeded extends RuntimeException {
        private static final long serialVersionUID = 1L;

        BudgetExceeded() {
            super(null, null, false, false);
        }
    }

    private static final class BudgetedChars implements CharSequence {
        private final String s;
        private final int[] budget;

        BudgetedChars(String s, int[] budget) {
            this.s = s;
            this.budget = budget;
        }

        @Override
        public char charAt(int index) {
            if (--budget[0] < 0) {
                throw new BudgetExceeded();
            }
            return s.charAt(index);
        }

        @Override
        public int length() {
            return s.length();
        }

        @Override
        public CharSequence subSequence(int start, int end) {
            return new BudgetedChars(s.substring(start, end), budget);
        }

        @Override
        public String toString() {
            return s;
        }
    }

    private static String fit(String v, int min, int max) {
        StringBuilder sb = new StringBuilder(v);
        while (sb.length() < min) {
            sb.append('a');
        }
        if (sb.length() > max) {
            sb.setLength(Math.max(0, max));
        }
        return sb.toString();
    }

    private static boolean has(String haystack, String... words) {
        for (String w : RiskClassifier.words(haystack)) {
            for (String needle : words) {
                if (w.equals(needle) || (needle.length() > 3 && w.contains(needle))) {
                    return true;
                }
            }
        }
        return false;
    }

    private static String attr(FormModel.Field f, String name) {
        String v = f.attribute(name);
        return v == null ? "" : v.trim();
    }

    private static BigDecimal decimal(String s) {
        if (s == null || s.isEmpty() || "any".equalsIgnoreCase(s) || s.length() > 40) {
            return null;
        }
        try {
            BigDecimal d = new BigDecimal(s);
            // 1e999999999 would print as a billion digits.
            if (Math.abs(d.scale()) > 30 || d.precision() - d.scale() > 30) {
                return null;
            }
            return d;
        } catch (NumberFormatException | ArithmeticException e) {
            return null;
        }
    }

    private static int integer(String s, int fallback) {
        try {
            return s.isEmpty() ? fallback : Integer.parseInt(s);
        } catch (NumberFormatException e) {
            return fallback;
        }
    }
}
