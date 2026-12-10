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

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Classifies crawl actions by risk (rule 6). Words come from the URL, link text and labels, the
 * form action, its id and name, its field names and its submit buttons; camelCase and separators
 * are split, so {@code deleteItem}, {@code /user_logout} and {@code Sign out} all match.
 */
public final class RiskClassifier {

    /** The class and the reason (the matched word or rule). */
    public record Verdict(RiskClass riskClass, String reason) {}

    private static final Set<String> END_SESSION_WORDS =
            Set.of("logout", "logoff", "signout", "signoff", "disconnect", "exit");
    private static final Set<String> END_SESSION_PAIRS =
            Set.of("log out", "log off", "sign out", "sign off", "end session");
    private static final Set<String> DESTRUCTIVE_WORDS =
            Set.of(
                    "delete",
                    "remove",
                    "destroy",
                    "drop",
                    "purge",
                    "unsubscribe",
                    "reset",
                    "wipe",
                    "erase",
                    "truncate");
    private static final Set<String> DESTRUCTIVE_PAIRS =
            Set.of(
                    "cancel account",
                    "close account",
                    "deactivate account",
                    "delete account",
                    "cancel subscription");

    /**
     * Strong keywords also found inside run-together words ({@code /dologout}, {@code deleteitem}).
     */
    private static final List<String> END_SESSION_SUBSTRINGS =
            List.of("logout", "logoff", "signout", "signoff");

    private static final List<String> DESTRUCTIVE_SUBSTRINGS =
            List.of("delete", "destroy", "purge", "unsubscribe", "remove", "wipe", "erase");
    private static final Set<String> PAYMENT_WORDS =
            Set.of(
                    "pay",
                    "payment",
                    "payments",
                    "checkout",
                    "purchase",
                    "transfer",
                    "buy",
                    "subscribe",
                    "donate");
    private static final Set<String> PAYMENT_PAIRS =
            Set.of("place order", "submit order", "confirm order", "complete order");
    private static final List<String> PAYMENT_SUBSTRINGS =
            List.of("checkout", "purchase", "payment", "placeorder");

    /** Sign-in words for non-GET forms (password-less and identifier-first sign-in too). */
    private static final Set<String> SIGN_IN_WORDS = Set.of("login", "logon", "signin", "magic");

    private static final Set<String> SIGN_IN_PAIRS =
            Set.of("log in", "sign in", "log on", "magic link");
    private static final List<String> SIGN_IN_STEMS = List.of("login", "logon", "signin");

    /** Account recovery: sends a reset or a sign-in link to an address. */
    private static final Set<String> RECOVERY_WORDS = Set.of("forgot", "recover", "recovery");

    private static final List<String> RECOVERY_STEMS = List.of("forgot", "recover");
    private static final Set<String> CHANGE_WORDS =
            Set.of("change", "update", "new", "edit", "set");
    private static final Set<String> CREDENTIAL_NAME_WORDS =
            Set.of("newpassword", "oldpassword", "currentpassword", "confirmpassword", "newemail");

    /** Classifies a GET link (or a URL found by another source). */
    public Verdict classifyLink(String method, CanonicalUrl url, String text, String labels) {
        if ("DELETE".equalsIgnoreCase(method)) {
            return new Verdict(RiskClass.DESTRUCTIVE, "method DELETE");
        }
        List<String> words = new ArrayList<>();
        words.addAll(words(url.getPath()));
        if (url.getQuery() != null) {
            words.addAll(words(url.getQuery()));
        }
        words.addAll(words(text));
        words.addAll(words(labels));
        boolean safeMethod = "GET".equalsIgnoreCase(method) || "HEAD".equalsIgnoreCase(method);
        Verdict v = dangerous(words);
        if (v != null && v.riskClass() == RiskClass.PAYMENT && safeMethod) {
            // Reading a checkout, cart or subscription page is not a payment; a GET link is one
            // only with a strong commit word (pay, pay now, purchase, place order, buy now ...).
            v = commitLink(words);
        }
        if (v != null) {
            return v;
        }
        if ("GET".equalsIgnoreCase(method) || "HEAD".equalsIgnoreCase(method)) {
            return new Verdict(RiskClass.READ, "safe method");
        }
        return new Verdict(RiskClass.CHANGE, "method " + method);
    }

    /**
     * Classifies a form submission with the given submit control (may be {@code null}).
     *
     * @param action the resolved action URL.
     */
    public Verdict classifyForm(FormModel form, CanonicalUrl action, FormModel.Submit submit) {
        List<String> words = new ArrayList<>();
        words.addAll(words(action.getPath()));
        if (action.getQuery() != null) {
            words.addAll(words(action.getQuery()));
        }
        words.addAll(words(form.getId()));
        words.addAll(words(form.getName()));
        if (submit != null) {
            words.addAll(words(submit.name()));
            words.addAll(words(submit.value()));
            words.addAll(words(submit.label()));
            words.addAll(words(submit.id()));
        }
        String override = null;
        for (FormModel.Field f : form.getFields()) {
            if ("hidden".equals(f.type()) && "_method".equalsIgnoreCase(f.name())) {
                override = f.value().toUpperCase(Locale.ROOT);
            }
            // What the form sends says what it does: names, and the values it carries as served
            // (hidden fields, pre-filled and pre-checked values), e.g. action=delete_user.
            if (!"_method".equalsIgnoreCase(f.name())) {
                words.addAll(words(f.name()));
                if (!f.value().isEmpty() && ValueClass.of(f.value()) == null) {
                    words.addAll(words(f.value()));
                }
            }
        }
        if ("DELETE".equals(override)) {
            return new Verdict(RiskClass.DESTRUCTIVE, "method override DELETE");
        }
        for (FormModel.Field f : form.getFields()) {
            if (!"select".equals(f.type()) || f.attributes().containsKey("disabled")) {
                continue;
            }
            // The filler never chooses an option whose own words are a forbidden class; a select
            // that offers only such options makes the whole form that class.
            Verdict unsafe = null;
            boolean safeChoice = false;
            for (FormModel.Option o : f.options()) {
                Verdict ov = optionVerdict(o);
                if (ov != null) {
                    if (unsafe == null) {
                        unsafe = ov;
                    }
                    continue;
                }
                words.addAll(words(o.value()));
                words.addAll(words(o.text()));
                if (FormFiller.isRealOption(o)) {
                    safeChoice = true;
                }
            }
            if (unsafe != null && !safeChoice) {
                return new Verdict(
                        unsafe.riskClass(),
                        unsafe.reason() + " (the only options of " + f.name() + ")");
            }
        }
        Verdict v = dangerous(words);
        boolean posts = !"GET".equals(form.methodFor(submit)) || override != null;
        Verdict auth = posts ? authentication(authWords(form, action, submit)) : null;
        if (v != null) {
            // Both are forbidden; an account recovery form ("Reset my password") is named for
            // what it is.
            if (v.riskClass() == RiskClass.DESTRUCTIVE
                    && auth != null
                    && auth.riskClass() == RiskClass.CHANGE_CREDENTIALS) {
                return auth;
            }
            return v;
        }
        if (auth != null) {
            return auth;
        }
        List<String> fieldWords = new ArrayList<>();
        for (FormModel.Field f : form.getFields()) {
            if (!"hidden".equals(f.type())) {
                fieldWords.addAll(words(f.name()));
                fieldWords.add(f.name().toLowerCase(Locale.ROOT).replaceAll("[^a-z]", ""));
            }
        }
        long passwords = form.countPasswordFields();
        boolean changeWords = words.stream().anyMatch(CHANGE_WORDS::contains);
        boolean credentialNames = fieldWords.stream().anyMatch(CREDENTIAL_NAME_WORDS::contains);
        boolean mentionsPassword =
                containsAny(words, "password", "passwd", "pwd")
                        || containsAny(fieldWords, "password", "passwd", "pwd");
        boolean mentionsEmail =
                containsAny(words, "email", "mail") || containsAny(fieldWords, "email");
        if (credentialNames
                || (changeWords && (mentionsPassword || mentionsEmail))
                || passwords > 1) {
            return new Verdict(
                    RiskClass.CHANGE_CREDENTIALS,
                    "change-password or change-email form (never submitted)");
        }
        if (passwords == 1) {
            boolean userField =
                    form.getFields().stream()
                            .anyMatch(
                                    f ->
                                            ("text".equals(f.type()) || "email".equals(f.type()))
                                                    && !f.name().isEmpty());
            if (userField) {
                return new Verdict(RiskClass.SIGN_IN, "sign-in form");
            }
            return new Verdict(
                    RiskClass.CHANGE_CREDENTIALS, "form with a password field (never submitted)");
        }
        if ("GET".equals(form.methodFor(submit))) {
            return new Verdict(RiskClass.READ, "GET form");
        }
        return new Verdict(RiskClass.CHANGE, "POST form");
    }

    /**
     * The forbidden class the words name, strongest first: END_SESSION, then DESTRUCTIVE (each by
     * whole words, then inside run-together words), and only then PAYMENT. A payment word never
     * hides a logout or a delete next to it (/checkout/deleteitem).
     */
    private static Verdict dangerous(List<String> words) {
        for (int i = 0; i < words.size(); i++) {
            String w = words.get(i);
            String pair = i + 1 < words.size() ? w + " " + words.get(i + 1) : null;
            if (END_SESSION_WORDS.contains(w)) {
                return new Verdict(RiskClass.END_SESSION, "ends the session: " + w);
            }
            if (pair != null && END_SESSION_PAIRS.contains(pair)) {
                return new Verdict(RiskClass.END_SESSION, "ends the session: " + pair);
            }
        }
        // Run-together words: accept false positives (they are listed as skipped, not hidden).
        for (String w : words) {
            for (String k : END_SESSION_SUBSTRINGS) {
                if (w.contains(k)) {
                    return new Verdict(RiskClass.END_SESSION, "ends the session: " + w);
                }
            }
        }
        for (int i = 0; i < words.size(); i++) {
            String w = words.get(i);
            String pair = i + 1 < words.size() ? w + " " + words.get(i + 1) : null;
            if (DESTRUCTIVE_WORDS.contains(w)) {
                return new Verdict(RiskClass.DESTRUCTIVE, "destructive: " + w);
            }
            if (pair != null && DESTRUCTIVE_PAIRS.contains(pair)) {
                return new Verdict(RiskClass.DESTRUCTIVE, "destructive: " + pair);
            }
        }
        for (String w : words) {
            for (String k : DESTRUCTIVE_SUBSTRINGS) {
                // "removed" and "deleted" name views of past actions (/removed-items), not actions.
                if (w.contains(k) && !w.equals(k + "d") && !w.equals(k + "ed")) {
                    return new Verdict(RiskClass.DESTRUCTIVE, "destructive: " + w);
                }
            }
        }
        Verdict v = paymentWords(words);
        if (v != null) {
            return v;
        }
        for (String w : words) {
            for (String k : PAYMENT_SUBSTRINGS) {
                if (w.contains(k)) {
                    return new Verdict(RiskClass.PAYMENT, "payment or commitment: " + w);
                }
            }
        }
        return null;
    }

    /** An option's own verdict (its value and text): a forbidden class, else {@code null}. */
    static Verdict optionVerdict(FormModel.Option o) {
        List<String> w = new ArrayList<>(words(o.value()));
        w.addAll(words(o.text()));
        return dangerous(w);
    }

    /** Words naming what a non-GET form does: its action, id, name and submit control. */
    private static List<String> authWords(
            FormModel form, CanonicalUrl action, FormModel.Submit submit) {
        List<String> w = new ArrayList<>(words(action.getPath()));
        if (action.getQuery() != null) {
            w.addAll(words(action.getQuery()));
        }
        w.addAll(words(form.getId()));
        w.addAll(words(form.getName()));
        if (submit != null) {
            w.addAll(words(submit.name()));
            w.addAll(words(submit.value()));
            w.addAll(words(submit.label()));
            w.addAll(words(submit.id()));
        }
        return w;
    }

    /**
     * Sign-in and account recovery without a password field: identifier-first sign-in (an email
     * field posted to /login), a "send me a sign-in link" form, /forgot-password, /account/recover.
     */
    private static Verdict authentication(List<String> words) {
        for (int i = 0; i < words.size(); i++) {
            String w = words.get(i);
            if (RECOVERY_WORDS.contains(w) || startsOrEnds(w, RECOVERY_STEMS)) {
                return new Verdict(
                        RiskClass.CHANGE_CREDENTIALS,
                        "account recovery form (never submitted): " + w);
            }
        }
        for (int i = 0; i < words.size(); i++) {
            String w = words.get(i);
            String pair = i + 1 < words.size() ? w + " " + words.get(i + 1) : null;
            if (SIGN_IN_WORDS.contains(w) || startsOrEnds(w, SIGN_IN_STEMS)) {
                return new Verdict(RiskClass.SIGN_IN, "sign-in form: " + w);
            }
            if (pair != null && SIGN_IN_PAIRS.contains(pair)) {
                return new Verdict(RiskClass.SIGN_IN, "sign-in form: " + pair);
            }
        }
        return null;
    }

    /** dologin, loginform, forgotpassword: a stem at either end ("signing" is not "signin"). */
    private static boolean startsOrEnds(String w, List<String> stems) {
        for (String k : stems) {
            if (w.length() > k.length()
                    && (w.endsWith(k) || (w.startsWith(k) && !w.startsWith(k + "g")))) {
                return true;
            }
        }
        return false;
    }

    /** Whether a URL path names a sign-in page (the same words as sign-in forms, and auth). */
    public static boolean isSignInPath(String path) {
        List<String> words = words(path);
        for (int i = 0; i < words.size(); i++) {
            String w = words.get(i);
            String pair = i + 1 < words.size() ? w + " " + words.get(i + 1) : null;
            if (("auth".equals(w) || SIGN_IN_WORDS.contains(w)) && !"magic".equals(w)) {
                return true;
            }
            if (startsOrEnds(w, SIGN_IN_STEMS)) {
                return true;
            }
            if (pair != null && SIGN_IN_PAIRS.contains(pair) && !"magic link".equals(pair)) {
                return true;
            }
        }
        return false;
    }

    private static Verdict paymentWords(List<String> words) {
        for (int i = 0; i < words.size(); i++) {
            String w = words.get(i);
            String pair = i + 1 < words.size() ? w + " " + words.get(i + 1) : null;
            if (PAYMENT_WORDS.contains(w)) {
                return new Verdict(RiskClass.PAYMENT, "payment or commitment: " + w);
            }
            if (pair != null && PAYMENT_PAIRS.contains(pair)) {
                return new Verdict(RiskClass.PAYMENT, "payment or commitment: " + pair);
            }
        }
        return null;
    }

    private static final Set<String> COMMIT_LINK_WORDS =
            Set.of(
                    "pay",
                    "paynow",
                    "purchase",
                    "placeorder",
                    "confirmorder",
                    "buynow",
                    "transfer",
                    "donate");
    private static final Set<String> COMMIT_LINK_PAIRS =
            Set.of(
                    "pay now",
                    "place order",
                    "confirm order",
                    "buy now",
                    "complete order",
                    "submit order");

    /** A GET link's payment verdict: only strong commit words, else {@code null} (read). */
    private static Verdict commitLink(List<String> words) {
        for (int i = 0; i < words.size(); i++) {
            String w = words.get(i);
            String pair = i + 1 < words.size() ? w + " " + words.get(i + 1) : null;
            if (COMMIT_LINK_WORDS.contains(w)) {
                return new Verdict(RiskClass.PAYMENT, "payment or commitment: " + w);
            }
            if (pair != null && COMMIT_LINK_PAIRS.contains(pair)) {
                return new Verdict(RiskClass.PAYMENT, "payment or commitment: " + pair);
            }
        }
        return null;
    }

    private static boolean containsAny(List<String> words, String... options) {
        for (String o : options) {
            if (words.contains(o)) {
                return true;
            }
        }
        return false;
    }

    /** Splits camelCase and every non-alphanumeric character; lower case. */
    static List<String> words(String s) {
        List<String> out = new ArrayList<>();
        if (s == null || s.isEmpty()) {
            return out;
        }
        String split =
                s.replaceAll("([a-z0-9])([A-Z])", "$1 $2")
                        .replaceAll("([A-Z])([A-Z][a-z])", "$1 $2");
        for (String w : split.toLowerCase(Locale.ROOT).split("[^a-z0-9]+")) {
            if (!w.isEmpty()) {
                out.add(w);
            }
        }
        return out;
    }
}
