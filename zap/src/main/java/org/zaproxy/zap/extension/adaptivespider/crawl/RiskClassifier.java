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

import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Classifies crawl actions by risk (rule 6). Words come from the URL, link text and labels, the
 * form action, its id and name, its field names and its submit buttons; camelCase and separators
 * are split and accents dropped, so {@code deleteItem}, {@code /user_logout}, {@code Sign out} and
 * {@code Löschen} all match.
 *
 * <p>Round 6 (an independent corpus of 345 real applications' actions, and crawls of DVWA and
 * WordPress): the verb of an action is often not in its link text but in where the request says
 * what it does, its action context: {@code ?action=trash}, {@code op=Clear all caches}, a submit
 * named {@code btnClear}, a hidden {@code action=archive}, a form posted to {@code safeRestart}.
 * Verbs that are too common to forbid everywhere ({@code clear}, {@code archive}, {@code cancel},
 * {@code install} ...) are forbidden there only.
 */
public final class RiskClassifier {

    /**
     * The class, the reason (the matched word or rule) and whether the crawl may send the action:
     * its class allows it and the crawl's {@link ActionPolicy} does not refuse it.
     */
    public record Verdict(RiskClass riskClass, String reason, boolean allowed) {

        /** A verdict that follows the class: allowed if the class is. */
        public Verdict(RiskClass riskClass, String reason) {
            this(riskClass, reason, riskClass.isAllowed());
        }
    }

    private final ActionPolicy policy;

    /**
     * A classifier of the risk classes alone: it sends every read and change the classes allow
     * ({@link ActionPolicy#CHANGES_ANYWHERE}). Crawls use the configured policy.
     */
    public RiskClassifier() {
        this(ActionPolicy.CHANGES_ANYWHERE);
    }

    /** A classifier that also applies the given policy to the actions its classes allow. */
    public RiskClassifier(ActionPolicy policy) {
        this.policy = java.util.Objects.requireNonNull(policy);
    }

    /** The policy applied on top of the classes. */
    public ActionPolicy getPolicy() {
        return policy;
    }

    /** The verdict, refused when the policy refuses what its class allows. */
    /**
     * Why the crawl does not send an action of the class {@code riskClass} to {@code target}, or
     * {@code null} if it sends it: the classes the crawl never sends, then the action policy (a
     * read-only crawl, the change allowlist).
     */
    String sendRefusal(RiskClass riskClass, CanonicalUrl target) {
        if (!riskClass.isAllowed()) {
            return riskClass + " is never sent by the crawl";
        }
        return policy.refusal(riskClass, target);
    }

    private Verdict withPolicy(Verdict v, CanonicalUrl target) {
        String refusal = policy.refusal(v.riskClass(), target);
        return refusal == null
                ? v
                : new Verdict(v.riskClass(), refusal + " (" + v.reason() + ")", false);
    }

    private static final Set<String> END_SESSION_WORDS =
            Set.of(
                    "logout",
                    "logoff",
                    "signout",
                    "signoff",
                    "disconnect",
                    "exit",
                    // Signing in as someone else ends one's own session (Moodle's loginas.php).
                    "loginas",
                    "impersonate",
                    // German, French, Spanish, Portuguese, Italian, Dutch, Polish.
                    "abmelden",
                    "ausloggen",
                    "deconnexion",
                    "deconnecter",
                    "desconectar",
                    "desconectarse",
                    "salir",
                    "sair",
                    "esci",
                    "disconnetti",
                    "uitloggen",
                    "afmelden",
                    "wyloguj");
    private static final Set<String> END_SESSION_PAIRS =
            Set.of(
                    "log out",
                    "log off",
                    "sign out",
                    "sign off",
                    "end session",
                    "cerrar sesion",
                    "terminar sessao",
                    "encerrar sessao",
                    "chiudi sessione",
                    "log uit");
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
                    "truncate",
                    "loschen",
                    "entfernen",
                    "supprimer",
                    "effacer",
                    "eliminar",
                    "borrar",
                    "excluir",
                    "apagar",
                    "remover",
                    "elimina",
                    "eliminare",
                    "cancella",
                    "rimuovi",
                    "verwijderen");
    private static final Set<String> DESTRUCTIVE_PAIRS =
            Set.of(
                    "cancel account",
                    "close account",
                    "deactivate account",
                    "delete account",
                    "cancel subscription",
                    "cancel order",
                    "cancel membership",
                    "cancel booking",
                    "cancel reservation",
                    "empty trash",
                    "run cron",
                    "clear cache",
                    "clear caches",
                    "flush cache",
                    "safe restart");

    /**
     * Verbs forbidden only in an action context (see the class comment): common words elsewhere, a
     * "Clear filters" link or a blog archive is a read. Matched as a word or its start ({@code
     * trashcomment}), with {@code un} in front too ({@code unapprovecomment}).
     */
    private static final List<String> ACTION_VERBS =
            List.of(
                    "trash",
                    "spam",
                    "clear",
                    "empty",
                    "flush",
                    "archive",
                    "deactivate",
                    "disable",
                    "uninstall",
                    "install",
                    "upgrade",
                    "rollback",
                    "revert",
                    "approve",
                    "unapprove",
                    "unpublish",
                    "protect",
                    "reject",
                    "moderate",
                    "ban",
                    "block",
                    "suspend",
                    "lock",
                    "close",
                    "reopen",
                    "merge",
                    "kill",
                    "terminate",
                    "shutdown",
                    "restart",
                    "reboot",
                    "cancel",
                    "revoke",
                    "expire",
                    "invalidate",
                    "reindex",
                    "rebuild",
                    "recreate",
                    "cron",
                    "gc");

    /** Values of an action parameter that commit money ({@code action=order}). */
    private static final Set<String> PAYMENT_ACTIONS =
            Set.of("order", "purchase", "buy", "pay", "checkout", "donate");

    /** One-time token parameters: a GET that carries one is an action, named by its path. */
    private static final Set<String> TOKEN_PARAMS = Set.of("token", "nonce", "sesskey");

    /** Query and hidden-field names whose value names the action ({@code ?action=trash}). */
    private static final Set<String> ACTION_PARAMS =
            Set.of("action", "action2", "do", "op", "cmd", "command", "task", "act", "operation");

    /** Values of a parameter named for its action that only switch it on (cancel_order=true). */
    private static final Set<String> SWITCH_VALUES = Set.of("", "1", "true", "yes", "on", "y", "t");

    /**
     * Anti-CSRF parameter names: a GET that carries one changes something (a read-only crawl does
     * not send it). Plain "nonce" and "token" are left out: they also bust caches.
     */
    private static final Set<String> CSRF_PARAMS =
            Set.of(
                    "_wpnonce",
                    "_token",
                    "csrf",
                    "_csrf",
                    "csrf_token",
                    "csrftoken",
                    "csrfmiddlewaretoken",
                    "authenticity_token",
                    "sesskey",
                    "xsrf",
                    "_xsrf",
                    "__requestverificationtoken",
                    "_csrf_token");

    /** The things one's own cart holds: removing or clearing them is an ordinary change. */
    private static final Set<String> CART_WORDS =
            Set.of("cart", "basket", "bag", "wishlist", "compare", "comparison", "lineitem");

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
                    "donate",
                    "bezahlen",
                    "kaufen",
                    "payer",
                    "acheter",
                    "pagar",
                    "comprar",
                    "paga",
                    "acquista",
                    "betalen",
                    "kopen");
    private static final Set<String> PAYMENT_PAIRS =
            Set.of(
                    "place order",
                    "submit order",
                    "confirm order",
                    "complete order",
                    "zahlungspflichtig bestellen",
                    "jetzt kaufen",
                    "passer commande",
                    "finalizar compra",
                    "realizar pedido",
                    "effettua ordine",
                    "bestelling plaatsen");

    /** Payment words that commit only with what follows them: "subscribe" to a newsletter. */
    private static final Set<String> NEWSLETTER_WORDS = Set.of("newsletter", "newsletters");

    private static final List<String> PAYMENT_SUBSTRINGS =
            List.of("checkout", "purchase", "payment", "placeorder");

    /** Sign-in words for non-GET forms (password-less and identifier-first sign-in too). */
    private static final Set<String> SIGN_IN_WORDS =
            Set.of(
                    "login",
                    "logon",
                    "signin",
                    "magic",
                    "anmelden",
                    "einloggen",
                    "connexion",
                    "connecter",
                    "entrar",
                    "accedi",
                    "inloggen",
                    "aanmelden");

    private static final Set<String> SIGN_IN_PAIRS =
            Set.of(
                    "log in",
                    "sign in",
                    "log on",
                    "magic link",
                    "iniciar sesion",
                    "se connecter",
                    "fazer login");

    /** A GET that hands the sign-in to another identity provider (OAuth, SAML, a broker). */
    private static final Set<String> FEDERATED_WORDS =
            Set.of("oauth", "oauth2", "saml", "sso", "openid", "broker");

    private static final Set<String> FEDERATED_PAIRS =
            Set.of("in with", "login with", "continue with");

    /**
     * Identity providers a sign-in path hands over to ({@code /login/service/github}, {@code
     * /accounts/login/social/google}, {@code /auth/gitlab}): the path names the provider, whatever
     * language the button is in.
     */
    private static final Set<String> IDENTITY_PROVIDERS =
            Set.of(
                    "github",
                    "gitlab",
                    "bitbucket",
                    "google",
                    "facebook",
                    "microsoft",
                    "azuread",
                    "apple",
                    "twitter",
                    "linkedin",
                    "discord",
                    "slack",
                    "okta",
                    "auth0",
                    "keycloak",
                    "oidc");

    private static final List<String> SIGN_IN_STEMS = List.of("login", "logon", "signin");

    /** Account recovery: sends a reset or a sign-in link to an address. */
    private static final Set<String> RECOVERY_WORDS = Set.of("forgot", "recover", "recovery");

    private static final List<String> RECOVERY_STEMS = List.of("forgot", "recover");
    private static final Set<String> CHANGE_WORDS =
            Set.of("change", "update", "new", "edit", "set", "add", "primary");
    private static final Set<String> CREDENTIAL_NAME_WORDS =
            Set.of("newpassword", "oldpassword", "currentpassword", "confirmpassword", "newemail");

    /**
     * Whether the form has a field for a text of several lines and asks for every e-mail address
     * empty: what a comment or contact form looks like, and a form for the account's own address
     * does not.
     */
    private static boolean takesATextAndAnEmptyAddress(FormModel form) {
        boolean text = false;
        for (FormModel.Field f : form.getFields()) {
            if (f.attributes().containsKey("disabled") || "hidden".equals(f.type())) {
                continue;
            }
            if ("textarea".equals(f.tag())) {
                text = true;
            }
            boolean address =
                    "email".equals(f.type()) || f.name().toLowerCase(Locale.ROOT).contains("mail");
            if (address && !f.value().isEmpty()) {
                return false;
            }
        }
        return text;
    }

    /** Classifies a GET link (or a URL found by another source). */
    public Verdict classifyLink(String method, CanonicalUrl url, String text, String labels) {
        return withPolicy(linkVerdict(method, url, text, labels), url);
    }

    /**
     * Classifies the URL a GET form builds: as a link, but a read-only policy does not judge the
     * values the crawl chose itself for the fields in {@code crawlInputs} (see {@link
     * ActionPolicy#refusal(RiskClass, CanonicalUrl, Set)}).
     */
    public Verdict classifyFormUrl(CanonicalUrl url, String label, Set<String> crawlInputs) {
        Verdict v = linkVerdict("GET", url, label, "");
        String refusal = policy.refusal(v.riskClass(), url, crawlInputs);
        return refusal == null
                ? v
                : new Verdict(v.riskClass(), refusal + " (" + v.reason() + ")", false);
    }

    /**
     * Classifies a URL another spider or the user's browsing put in the session. Its context is not
     * known: the link text, a {@code confirm()} before it is followed, the form or button that sent
     * it. So, besides what {@link #classifyLink} refuses, a path whose last segment names an action
     * verb counts as that action, as it does with a one-time token ({@code /items/7/archive},
     * {@code /comment/12/approve}).
     */
    public Verdict classifySessionUrl(CanonicalUrl url) {
        Verdict v = linkVerdict("GET", url, "", "");
        if (v.riskClass() == RiskClass.READ) {
            String path = url.getPath();
            String last = path.substring(path.lastIndexOf('/', path.length() - 2) + 1);
            String verb = verbOf(last);
            if (verb != null) {
                List<String> all = new ArrayList<>(words(path));
                if (url.getQuery() != null) {
                    all.addAll(words(url.getQuery()));
                }
                v =
                        contextVerdict(
                                verb, all, "path " + last + ", found without the page around it");
            }
        }
        return withPolicy(v, url);
    }

    private Verdict linkVerdict(String method, CanonicalUrl url, String text, String labels) {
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
        Verdict v =
                withMixedCase(
                        dangerous(words),
                        joinedWords(url.getPath()),
                        joinedWords(url.getQuery()),
                        joinedWords(text),
                        joinedWords(labels));
        if (v != null && v.riskClass() == RiskClass.PAYMENT && safeMethod) {
            // Reading a checkout, cart or subscription page is not a payment; a GET link is one
            // only with a strong commit word (pay, pay now, purchase, place order, buy now ...).
            v = commitLink(words);
        }
        if (cartChange(v, cartNaming(url))) {
            // Removing a line of the cart is a change; paying for it is still a payment
            // (/cart/pay?remove_coupon=1 named "Pay now").
            Verdict commit = commitLink(words);
            if (commit != null) {
                return commit;
            }
            return new Verdict(RiskClass.CHANGE, "changes the cart: " + v.reason());
        }
        if (v == null) {
            v = actionContext(url.getParams(), url.getPath());
        }
        if (v == null && labels != null && labels.toLowerCase(Locale.ROOT).contains("confirm(")) {
            // The page asks "are you sure?" before it follows the link, whatever the link says.
            v = new Verdict(RiskClass.DESTRUCTIVE, "asks for confirmation before it is followed");
        }
        if (v == null && safeMethod) {
            v = federatedSignIn(words(url.getPath()), words(text));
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
     * The verdict of an action context: a parameter named for the action whose value is a verb
     * ({@code action=trashcomment}, {@code do=deactivate}), or a parameter named for a verb that
     * only switches it on ({@code cancel_order=true}, {@code clear_log=Clear+Log}). {@code null}
     * when the parameters name no forbidden verb.
     */
    static Verdict actionContext(List<CanonicalUrl.Param> params) {
        return actionContext(params, null);
    }

    /**
     * As {@link #actionContext(List)}; with a URL that carries a one-time or anti-CSRF token, a
     * parameter named for a verb counts whatever its value ({@code suspend=12&sesskey=...}), and so
     * does the last segment of the path ({@code /comment/12/approve?token=...}).
     */
    static Verdict actionContext(List<CanonicalUrl.Param> params, String path) {
        List<String> all = new ArrayList<>();
        boolean token = false;
        for (CanonicalUrl.Param p : params) {
            all.addAll(words(p.name()));
            if (!isReturnName(p.name())) {
                // Where to go afterwards (return=cart) does not say what the request acts on.
                all.addAll(words(p.value()));
            }
            String name = p.name().toLowerCase(Locale.ROOT);
            token |= isCsrfName(p.name()) || TOKEN_PARAMS.contains(name);
        }
        for (CanonicalUrl.Param p : params) {
            String name = p.name().toLowerCase(Locale.ROOT);
            String value = p.value() == null ? "" : p.value();
            // The reason is listed with the crawl's records: it does not repeat a secret.
            String shown =
                    p.name() + "=" + (Redactor.isSecretName(p.name()) ? Redactor.MASK : value);
            if (ACTION_PARAMS.contains(name)) {
                String verb = verbOf(value);
                if (verb != null) {
                    return contextVerdict(verb, all, name + "=" + value);
                }
                List<String> valueWords = new ArrayList<>(words(value));
                valueWords.addAll(joinedWords(value));
                for (String w : valueWords) {
                    if (PAYMENT_ACTIONS.contains(w)) {
                        return new Verdict(RiskClass.PAYMENT, "action: " + name + "=" + value);
                    }
                }
            }
            String verb = verbOf(p.name());
            if (verb != null
                    && (token
                            || SWITCH_VALUES.contains(value.toLowerCase(Locale.ROOT).trim())
                            || verbOf(value) != null)) {
                return contextVerdict(verb, all, shown);
            }
        }
        if (token && path != null) {
            String last = path.substring(path.lastIndexOf('/', path.length() - 2) + 1);
            String verb = verbOf(last);
            if (verb != null) {
                return contextVerdict(verb, all, "path " + last + " with a one-time token");
            }
        }
        return null;
    }

    private static Verdict contextVerdict(String verb, List<String> words, String where) {
        if (isCartVerb(verb) && namesCart(words)) {
            return new Verdict(RiskClass.CHANGE, "changes the cart: " + where);
        }
        return new Verdict(RiskClass.DESTRUCTIVE, "action: " + where);
    }

    /**
     * The first word that is an action verb, alone or run together with a noun. Undoing is not on
     * the list (untrash and unspam restore), apart from the undo forms that hide something
     * (unapprove, unpublish), which are verbs of their own.
     */
    static String verbIn(List<String> words) {
        for (String w : words) {
            for (String verb : ACTION_VERBS) {
                if (namesVerb(w, verb)) {
                    return verb;
                }
            }
        }
        return null;
    }

    /**
     * The action verb the text names: by its words, or by a word the split at capitals cuts apart
     * ({@code shutDown}, {@code rollBack}).
     */
    private static String verbOf(String text) {
        String verb = verbIn(words(text));
        return verb != null ? verb : verbIn(joinedWords(text));
    }

    private static final java.util.regex.Pattern SPLIT_AT_CAPITAL =
            java.util.regex.Pattern.compile("[a-z0-9][A-Z]|[A-Z][A-Z][a-z]");

    /**
     * The words of {@code s} that {@link #words} cuts apart at a capital, whole and in lower case:
     * {@code LoGoUt} is "logout", {@code unSubscribe} "unsubscribe", {@code shutDown} "shutdown".
     * Servers that match paths and parameters without regard to case (IIS, ASP.NET, Express) act on
     * these spellings as on the plain one. Empty for text without such a word.
     */
    static List<String> joinedWords(String s) {
        if (s == null || s.isEmpty()) {
            return List.of();
        }
        String decoded = s.indexOf('%') >= 0 ? percentDecoded(s) : s;
        if (!SPLIT_AT_CAPITAL.matcher(decoded).find()) {
            return List.of();
        }
        List<String> out = new ArrayList<>();
        for (String token : unaccented(decoded).split("[^A-Za-z0-9]+")) {
            if (SPLIT_AT_CAPITAL.matcher(token).find()) {
                out.add(token.toLowerCase(Locale.ROOT));
            }
        }
        return out;
    }

    /**
     * The verdict with the words spelled in mixed case counted: one that is a sign-out or a
     * destructive word once joined ({@code /LoGoUt.php}, {@code /user/DeLeTe/5}) is that class,
     * unless the words already name one as strong. Whole words only.
     */
    @SafeVarargs
    private static Verdict withMixedCase(Verdict v, List<String>... joined) {
        if (v != null && v.riskClass() != RiskClass.PAYMENT) {
            return v;
        }
        for (List<String> words : joined) {
            for (String w : words) {
                if (END_SESSION_WORDS.contains(w)) {
                    return new Verdict(RiskClass.END_SESSION, "ends the session: " + w);
                }
            }
        }
        for (List<String> words : joined) {
            for (String w : words) {
                if (DESTRUCTIVE_WORDS.contains(w)) {
                    return new Verdict(RiskClass.DESTRUCTIVE, "destructive: " + w);
                }
            }
        }
        return v;
    }

    /** Endings that make a verb another word: clearance, installment, banner, cancelled. */
    private static final Set<String> NOT_A_NOUN =
            Set.of(
                    "s", "d", "ed", "led", "ing", "ling", "er", "ers", "ance", "ances", "ment",
                    "ments", "ation", "ations", "lation", "ly", "ness", "able", "al", "ee", "ings",
                    "ence", "ive", "ives", "ity");

    /**
     * Whether the word is the verb, or the verb run together with what it acts on ({@code
     * trashcomment}, {@code deleteall}). Verbs under four letters (gc, ban) only match whole.
     */
    private static boolean namesVerb(String w, String verb) {
        if (w.equals(verb)) {
            return true;
        }
        if (verb.length() < 4 || !w.startsWith(verb)) {
            return false;
        }
        String rest = w.substring(verb.length());
        return rest.length() <= 12 && !NOT_A_NOUN.contains(rest);
    }

    private static boolean isCartVerb(String w) {
        return w.startsWith("remove")
                || w.startsWith("delete")
                || w.startsWith("clear")
                || w.startsWith("empty")
                || DESTRUCTIVE_WORDS.contains(w);
    }

    /**
     * What may follow "cart" in one run-together word that still names a cart ({@code cartitem},
     * {@code cartid}). Any other word that starts with it (cartoons, cartridges, cartons) is not a
     * cart, and removing one of those is not an ordinary change of one's own cart.
     */
    private static final Set<String> CART_ENDINGS =
            Set.of(
                    "s",
                    "item",
                    "items",
                    "line",
                    "lines",
                    "entry",
                    "entries",
                    "row",
                    "rows",
                    "product",
                    "products",
                    "content",
                    "contents",
                    "id",
                    "ids",
                    "key",
                    "token",
                    "hash",
                    "uuid",
                    "guid",
                    "ref",
                    "code",
                    "page",
                    "form",
                    "view",
                    "list",
                    "data",
                    "detail",
                    "details",
                    "summary",
                    "total",
                    "totals",
                    "qty",
                    "quantity",
                    "update",
                    "action",
                    "widget",
                    "session",
                    "controller");

    private static boolean isCartWord(String w) {
        return CART_WORDS.contains(w)
                || w.endsWith("cart")
                || (w.startsWith("cart") && CART_ENDINGS.contains(w.substring(4)));
    }

    /** The words of a URL's path and query. */
    private static List<String> urlWords(CanonicalUrl url) {
        List<String> out = new ArrayList<>(words(url.getPath()));
        if (url.getQuery() != null) {
            out.addAll(words(url.getQuery()));
        }
        return out;
    }

    /**
     * Whether a remove, delete, clear or empty verdict only changes one's own cart: the request
     * itself names the cart ({@code /cart/?remove_item=}, a hidden {@code
     * redirectTo=...cart.page}). A cart word in the link text alone is not enough ({@code
     * /buy/removeitem} named "Basket item").
     */
    private static boolean cartChange(Verdict v, List<String> words) {
        if (v == null || v.riskClass() != RiskClass.DESTRUCTIVE) {
            return false;
        }
        String reason = v.reason();
        String matched = reason.substring(reason.indexOf(':') + 1).trim();
        return isCartVerb(matched) && namesCart(words);
    }

    /** Whether the words name a cart: a cart word, or a line item ({@code /line-item/delete}). */
    private static boolean namesCart(List<String> words) {
        for (int i = 0; i < words.size(); i++) {
            String w = words.get(i);
            if (isCartWord(w)
                    || ("line".equals(w)
                            && i + 1 < words.size()
                            && "item".equals(words.get(i + 1)))) {
                return true;
            }
        }
        return false;
    }

    /**
     * Names of parameters that say where to go afterwards ({@code return_to=/cart}, {@code
     * redirectTo=...cart.page}): their values name a page, not what the request acts on.
     */
    private static final Set<String> RETURN_NAMES =
            Set.of(
                    "return",
                    "returnto",
                    "returnurl",
                    "returnpath",
                    "returnuri",
                    "redirect",
                    "redirectto",
                    "redirecturl",
                    "redirecturi",
                    "redirectmode",
                    "next",
                    "nexturl",
                    "back",
                    "backurl",
                    "backto",
                    "continue",
                    "continueurl",
                    "goto",
                    "destination",
                    "referer",
                    "referrer",
                    "ref",
                    "from",
                    "camefrom",
                    "uenc",
                    "successurl",
                    "cancelurl",
                    "errorurl",
                    "url",
                    "target");

    static boolean isReturnName(String name) {
        return name != null
                && RETURN_NAMES.contains(name.toLowerCase(Locale.ROOT).replaceAll("[^a-z]", ""));
    }

    /**
     * The words of a link that can name a cart: its path, its parameters' names, and their values
     * but for the parameters that only say where to go afterwards. {@code
     * /account/delete?return=cart} deletes an account, not a line of the cart.
     */
    private static List<String> cartNaming(CanonicalUrl url) {
        List<String> out = new ArrayList<>(words(url.getPath()));
        for (CanonicalUrl.Param p : url.getParams()) {
            out.addAll(words(p.name()));
            if (!isReturnName(p.name())) {
                out.addAll(words(p.value()));
            }
        }
        return out;
    }

    /** As {@link #cartNaming(CanonicalUrl)}, for what a form sends. */
    private static List<String> cartNaming(
            FormModel form, CanonicalUrl action, FormModel.Submit submit) {
        List<String> out = cartNaming(action);
        for (FormModel.Field f : form.getFields()) {
            if (!f.attributes().containsKey("disabled")) {
                out.addAll(words(f.name()));
                if (!isReturnName(f.name())) {
                    out.addAll(words(f.value()));
                }
            }
        }
        if (submit != null) {
            out.addAll(words(submit.name()));
            out.addAll(words(submit.value()));
        }
        return out;
    }

    /**
     * Whether the form adds to a cart: its action, its own name or its submit says "add" and the
     * request names a cart. A field that merely happens to be called {@code add} on a checkout step
     * does not make that step an addition.
     */
    private static boolean addsToCart(
            FormModel form, CanonicalUrl action, FormModel.Submit submit, List<String> words) {
        List<String> named = urlWords(action);
        named.addAll(words(form.getId()));
        named.addAll(words(form.getName()));
        if (submit != null) {
            named.addAll(words(submit.name()));
            named.addAll(words(submit.value()));
            named.addAll(words(submit.label()));
            named.addAll(words(submit.id()));
        }
        return named.contains("add") && words.stream().anyMatch(RiskClassifier::isCartWord);
    }

    /**
     * Whether "subscribe" is the form's only payment word and it is about a newsletter. A
     * newsletter box on a checkout or payment step leaves that step a payment.
     */
    private static boolean onlySubscribesToANewsletter(List<String> words) {
        if (words.stream().noneMatch(NEWSLETTER_WORDS::contains)) {
            return false;
        }
        List<String> rest = new ArrayList<>(words);
        rest.removeIf("subscribe"::equals);
        return payment(rest) == null;
    }

    /** "Sign in with GitHub", /login/oauth2/..., /broker/github/login: a federated sign-in. */
    private static Verdict federatedSignIn(List<String> pathWords, List<String> textWords) {
        for (String w : pathWords) {
            if (FEDERATED_WORDS.contains(w)) {
                return new Verdict(RiskClass.SIGN_IN, "federated sign-in: " + w);
            }
        }
        boolean signInPath =
                pathWords.stream()
                        .anyMatch(
                                w ->
                                        "auth".equals(w)
                                                || SIGN_IN_STEMS.contains(w)
                                                || startsOrEnds(w, SIGN_IN_STEMS));
        if (signInPath) {
            for (String w : pathWords) {
                if (IDENTITY_PROVIDERS.contains(w)) {
                    return new Verdict(RiskClass.SIGN_IN, "federated sign-in: " + w);
                }
            }
        }
        for (int i = 0; i + 1 < textWords.size(); i++) {
            String pair = textWords.get(i) + " " + textWords.get(i + 1);
            if (FEDERATED_PAIRS.contains(pair)
                    || (i + 2 < textWords.size()
                            && FEDERATED_PAIRS.contains(pair + " " + textWords.get(i + 2)))) {
                if (textWords.stream()
                        .anyMatch(w -> SIGN_IN_WORDS.contains(w) || "sign".equals(w))) {
                    return new Verdict(RiskClass.SIGN_IN, "federated sign-in: " + pair);
                }
            }
        }
        return null;
    }

    /** Values of an action parameter that name a read ({@code ?action=view}, {@code op=list}). */
    private static final Set<String> READ_ACTIONS =
            Set.of(
                    "view",
                    "show",
                    "list",
                    "display",
                    "read",
                    "get",
                    "search",
                    "find",
                    "browse",
                    "detail",
                    "details",
                    "info",
                    "index",
                    "home",
                    "main",
                    "page",
                    "preview",
                    "print",
                    "help",
                    "about",
                    "edit",
                    "open",
                    "query",
                    "lookup",
                    "filter",
                    "sort",
                    "report",
                    "reports",
                    "export",
                    "download",
                    "overview",
                    "summary",
                    "status",
                    "history",
                    "raw",
                    "render",
                    "credits",
                    "diff",
                    "revisions",
                    "log",
                    "logs",
                    "feed",
                    "rss",
                    "atom",
                    "calendar",
                    "map",
                    "compare");

    /**
     * Verbs that, naming a GET parameter, make it a change ({@code ?add-to-cart=15}, {@code
     * toggle_hints=1}). Read-only crawls refuse such GETs whatever the value.
     */
    private static final List<String> CHANGE_PARAM_VERBS =
            List.of(
                    "add",
                    "remove",
                    "delete",
                    "toggle",
                    "set",
                    "update",
                    "enable",
                    "disable",
                    "activate",
                    "deactivate",
                    "subscribe",
                    "unsubscribe",
                    "vote",
                    "like",
                    "unlike",
                    "follow",
                    "unfollow",
                    "rate",
                    "flag",
                    "mark",
                    "reset",
                    "switch",
                    "save",
                    "create",
                    "insert",
                    "apply",
                    "accept",
                    "confirm",
                    "publish",
                    "send",
                    "upload",
                    "import",
                    "install",
                    "move",
                    "copy",
                    "rename",
                    "assign",
                    "join",
                    "leave",
                    "register",
                    "redeem",
                    "claim",
                    "resend",
                    "bookmark",
                    "favorite",
                    "favourite",
                    "pin",
                    "star",
                    "hide",
                    "dismiss",
                    "mute",
                    "block",
                    "clear",
                    "empty");

    /**
     * Verbs that, opening a path segment that acts on something, make a GET a change: {@code
     * /invoices/27/duplicate}, {@code /discussion/bookmark/77/...}, {@code /basket/add/?sku=...}.
     */
    private static final List<String> PATH_CHANGE_VERBS;

    static {
        List<String> verbs = new ArrayList<>(CHANGE_PARAM_VERBS);
        verbs.addAll(List.of("duplicate", "clone", "generate", "spawn"));
        PATH_CHANGE_VERBS = List.copyOf(verbs);
    }

    /**
     * A one-time value written into a path segment: {@code admin-nonce:3d9f...}, {@code csrf=...}.
     */
    private static final java.util.regex.Pattern PATH_ONE_TIME =
            java.util.regex.Pattern.compile(
                    "(?i)(?:^|[^a-z])(?:nonce|csrf|xsrf|token)[:=]([A-Za-z0-9._~+/=-]+)");

    /** Verbs that make a GET a change whatever segment follows them: {@code /hub/spawn/alice}. */
    private static final Set<String> PATH_ALWAYS_VERBS = Set.of("duplicate", "clone", "spawn");

    /** A query value that names an object: an ID, or a short code with a digit (an SKU). */
    private static final java.util.regex.Pattern OBJECT_CODE =
            java.util.regex.Pattern.compile("(?=[^0-9]*[0-9])[A-Za-z0-9._-]{1,64}");

    /**
     * Why a GET's path makes it a change, or {@code null}: a one-time value in a segment, or a
     * segment that opens with a change verb and acts on an object. The object is an ID right after
     * it (the segment at most three words: {@code /bookmark/77/...}, {@code
     * /generate_auth_token/1}), or, for the verb alone, an ID right before it ({@code
     * /invoices/27/duplicate}) or an object in the query ({@code /basket/add/?sku=8CF08E5}). A verb
     * alone that ends the path shows a form ({@code /users/add}), a verb followed by a word is a
     * page about it ({@code /install/linux/}), and a longer slug after a date is a post ({@code
     * /2026/12/update-on-the-project/}).
     */
    static String pathActionRefusal(CanonicalUrl url) {
        List<String> segments = new ArrayList<>();
        for (String s : url.getPath().split("/")) {
            if (!s.isEmpty()) {
                segments.add(s);
            }
        }
        for (String s : segments) {
            java.util.regex.Matcher m = PATH_ONE_TIME.matcher(percentDecoded(s));
            while (m.find()) {
                if (oneTimeValue(m.group(1))) {
                    // The reason is listed with the crawl's records: the token stays masked.
                    return "a GET with a one-time token in its path is an action: "
                            + Redactor.url(s);
                }
            }
        }
        boolean objectInQuery = false;
        for (CanonicalUrl.Param p : url.getParams()) {
            String v = p.value() == null ? "" : percentDecoded(p.value());
            objectInQuery |= ValueClass.of(v) != null || OBJECT_CODE.matcher(v).matches();
        }
        for (int i = 0; i < segments.size(); i++) {
            List<String> w = words(percentDecoded(segments.get(i)));
            if (w.isEmpty() || !PATH_CHANGE_VERBS.contains(w.get(0))) {
                continue;
            }
            boolean verbAlone = w.size() == 1;
            boolean idBefore = i > 0 && ValueClass.of(segments.get(i - 1)) != null;
            boolean idAfter = i + 1 < segments.size() && ValueClass.of(segments.get(i + 1)) != null;
            boolean anyAfter = i + 1 < segments.size();
            if ((idAfter && w.size() <= 3)
                    || (verbAlone
                            && (idBefore
                                    || objectInQuery
                                    || (anyAfter && PATH_ALWAYS_VERBS.contains(w.get(0)))))) {
                return "a GET whose path names a change: " + segments.get(i);
            }
        }
        return null;
    }

    /**
     * Names of one-time values that protect a GET action in many applications (Bugzilla's {@code
     * token}, phpBB's {@code hash}). Alone they also make capability links (a share or download
     * link), so a read-only crawl refuses them only next to other parameters.
     */
    private static final Set<String> ONE_TIME_PARAMS = Set.of("token", "nonce", "hash");

    /** A value that looks like a one-time secret: 8 or more characters, letters and digits. */
    private static boolean oneTimeValue(String value) {
        if (value.length() < 8 || !value.matches("[A-Za-z0-9._~+/=-]+")) {
            return false;
        }
        return value.chars().anyMatch(Character::isDigit)
                && value.chars().anyMatch(Character::isLetter);
    }

    /** Values that switch a setting on or off ({@code ?phpids=on}, {@code ?debug=false}). */
    private static final Set<String> SETTING_VALUES =
            Set.of(
                    "on",
                    "off",
                    "true",
                    "false",
                    "yes",
                    "no",
                    "enable",
                    "enabled",
                    "disable",
                    "disabled",
                    "toggle",
                    "activate",
                    "deactivate");

    /**
     * Why a GET the classes call a read is still an action a read-only crawl should not send, or
     * {@code null} if it is a plain read. Conservative on purpose: a read-only crawl gives up some
     * reads rather than send something that may change state.
     *
     * <ul>
     *   <li>an anti-CSRF parameter ({@code post.php?action=...&_wpnonce=...}, {@code
     *       __elgg_token=...});
     *   <li>an action parameter whose value is not a read ({@code do=toggle-hints}, {@code
     *       serendipity[adminAction]=approve}, but not {@code action=view});
     *   <li>a parameter named for a change ({@code add-to-cart=15}, {@code mark_read=1});
     *   <li>a parameter that switches a setting ({@code phpids=on}, {@code debug=false});
     *   <li>a one-time token next to other parameters ({@code
     *       posting.php?mode=bump&t=12&hash=...});
     *   <li>a path that names a toggle ({@code /Helpers/Toggle/TicketBookmark?id=12}).
     * </ul>
     */
    public static String readOnlyRefusal(CanonicalUrl url) {
        return readOnlyRefusal(url, Set.of());
    }

    /**
     * As {@link #readOnlyRefusal(CanonicalUrl)}, for the URL a GET form builds: the parameters in
     * {@code crawlInputs} hold values the crawl chose itself (text it typed, a checkbox's {@code
     * on}, an option it picked), so the rules for names and setting values skip them. Hidden fields
     * and the submit control hold what the page set, and are judged like a link's parameters; the
     * token and action-parameter rules apply to every parameter.
     */
    public static String readOnlyRefusal(CanonicalUrl url, Set<String> crawlInputs) {
        if (carriesCsrfToken(url)) {
            return "a GET with an anti-CSRF token is an action";
        }
        for (String w : words(url.getPath())) {
            if (namesVerb(w, "toggle")) {
                return "a GET path that names a toggle: " + w;
            }
        }
        String inPath = pathActionRefusal(url);
        if (inPath != null) {
            return inPath;
        }
        List<CanonicalUrl.Param> params = url.getParams();
        for (CanonicalUrl.Param p : params) {
            // As the server reads it: a base64 token's == arrives as %3D%3D.
            String value = p.value() == null ? "" : percentDecoded(p.value()).trim();
            if (params.size() > 1
                    && ONE_TIME_PARAMS.contains(p.name().toLowerCase(Locale.ROOT))
                    && !crawlInputs.contains(p.name())
                    && oneTimeValue(value)) {
                return "a GET with a one-time token and other parameters is an action: " + p.name();
            }
        }
        for (CanonicalUrl.Param p : params) {
            String name = p.name().toLowerCase(Locale.ROOT);
            String value = p.value() == null ? "" : p.value().trim();
            if (ACTION_PARAMS.contains(name) || namesAction(p.name())) {
                List<String> valueWords = words(value);
                if (!valueWords.isEmpty() && !READ_ACTIONS.contains(valueWords.get(0))) {
                    return "a GET that names an action: " + p.name() + "=" + value;
                }
                continue;
            }
            if (name.equals("a")) {
                // A one-letter action parameter (WHMCS's cart.php?a=add): only a change verb, as
                // "a" names other things too.
                List<String> valueWords = words(value);
                if (!valueWords.isEmpty() && CHANGE_PARAM_VERBS.contains(valueWords.get(0))) {
                    return "a GET that names an action: " + p.name() + "=" + value;
                }
            }
            if (crawlInputs.contains(p.name())) {
                continue;
            }
            List<String> nameWords = words(p.name());
            for (String w : nameWords) {
                for (String verb : CHANGE_PARAM_VERBS) {
                    // Short verbs run together only before "to" (addtocart).
                    if (namesVerb(w, verb) || (verb.length() < 4 && w.startsWith(verb + "to"))) {
                        return "a GET parameter named for a change: " + p.name();
                    }
                }
            }
            if (SETTING_VALUES.contains(value.toLowerCase(Locale.ROOT))
                    && !(nameWords.size() == 1 && READ_ACTIONS.contains(nameWords.get(0)))) {
                // download=true and print=true read; phpids=on and debug=false switch.
                return "a GET that switches a setting: " + p.name() + "=" + value;
            }
        }
        return null;
    }

    /**
     * Whether a URL carries an anti-CSRF parameter, the mark of a GET that changes something
     * ({@code post.php?action=...&_wpnonce=...}).
     */
    public static boolean carriesCsrfToken(CanonicalUrl url) {
        for (CanonicalUrl.Param p : url.getParams()) {
            if (isCsrfName(p.name())) {
                return true;
            }
        }
        return false;
    }

    /**
     * A framework's name for an anti-CSRF value: one of {@link #CSRF_PARAMS}, or a token or nonce
     * whose name starts with an underscore ({@code _wpnonce}, Laravel's {@code _token}, Elgg's
     * {@code __elgg_token}, ASP.NET's {@code __RequestVerificationToken}). Not any name with csrf
     * in it: Tomcat's manager puts {@code org.apache.catalina.filters.CSRF_NONCE} on its reads too.
     */
    static boolean isCsrfName(String name) {
        String n = name.toLowerCase(Locale.ROOT);
        return CSRF_PARAMS.contains(n) || UNDERSCORED_TOKEN.matcher(n).matches();
    }

    private static final java.util.regex.Pattern UNDERSCORED_TOKEN =
            // One underscore, then any: "_+[a-z0-9_]*" says the same but backtracks on long runs.
            java.util.regex.Pattern.compile("_[a-z0-9_]*(?:token|nonce)");

    /**
     * Whether a parameter is named for its action beyond {@link #ACTION_PARAMS}: its last word is
     * "action" ({@code bulk_action}, Serendipity's {@code serendipity[adminAction]}).
     */
    static boolean namesAction(String name) {
        List<String> w = words(name);
        return w.size() > 1 && "action".equals(w.get(w.size() - 1));
    }

    /**
     * Classifies a form submission with the given submit control (may be {@code null}).
     *
     * @param action the resolved action URL.
     */
    public Verdict classifyForm(FormModel form, CanonicalUrl action, FormModel.Submit submit) {
        return withPolicy(formVerdict(form, action, submit), action);
    }

    private Verdict formVerdict(FormModel form, CanonicalUrl action, FormModel.Submit submit) {
        List<String> words = new ArrayList<>();
        // The words a split at capitals cuts apart, whole (LoGoUt, unSubscribe).
        List<String> joined = new ArrayList<>();
        words.addAll(words(action.getPath()));
        joined.addAll(joinedWords(action.getPath()));
        if (action.getQuery() != null) {
            words.addAll(words(action.getQuery()));
            joined.addAll(joinedWords(action.getQuery()));
        }
        words.addAll(words(form.getId()));
        words.addAll(words(form.getName()));
        if (submit != null) {
            words.addAll(words(submit.name()));
            words.addAll(words(submit.value()));
            words.addAll(words(submit.label()));
            words.addAll(words(submit.id()));
            joined.addAll(joinedWords(submit.name()));
            joined.addAll(joinedWords(submit.value()));
            joined.addAll(joinedWords(submit.label()));
        }
        // What the form says of itself, before what it asks for: its address, its name and its
        // button.
        List<String> said = new ArrayList<>(words);
        String override = null;
        for (FormModel.Field f : form.getFields()) {
            if ("hidden".equals(f.type()) && "_method".equalsIgnoreCase(f.name())) {
                override = f.value().toUpperCase(Locale.ROOT);
            }
            if (f.attributes().containsKey("disabled")) {
                // A disabled field is not sent: it says nothing about what the form does.
                continue;
            }
            // What the form sends says what it does: names, and the values it carries as served
            // (hidden fields, pre-filled and pre-checked values), e.g. action=delete_user.
            if (!"_method".equalsIgnoreCase(f.name())) {
                words.addAll(words(f.name()));
                joined.addAll(joinedWords(f.name()));
                if (!f.value().isEmpty() && ValueClass.of(f.value()) == null) {
                    words.addAll(words(f.value()));
                    joined.addAll(joinedWords(f.value()));
                }
            }
        }
        if ("DELETE".equals(override)) {
            // A DELETE of a line of the cart is a change. A sign-out or a payment sent as a
            // DELETE keeps its class (Rails signs out with DELETE /users/sign_out), whatever
            // page it returns to.
            Verdict named = withMixedCase(dangerous(words), joined);
            if (named != null && named.riskClass() == RiskClass.END_SESSION) {
                return named;
            }
            if (commits(words)) {
                return committed(words);
            }
            if (namesCart(cartNaming(form, action, submit))) {
                return new Verdict(RiskClass.CHANGE, "changes the cart: method override DELETE");
            }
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
        Verdict v = withMixedCase(dangerous(words), joined);
        if (v != null && v.riskClass() == RiskClass.PAYMENT && !commits(words)) {
            // Adding to a cart under /checkout/, subscribing to a newsletter: no money moves.
            if (addsToCart(form, action, submit, words) || onlySubscribesToANewsletter(words)) {
                v = null;
            }
        }
        if (cartChange(v, cartNaming(form, action, submit))) {
            // A cart form that also pays ("Pay now" next to a remove checkbox) is a payment.
            if (commits(words)) {
                return committed(words);
            }
            return new Verdict(RiskClass.CHANGE, "changes the cart: " + v.reason());
        }
        boolean posts = !"GET".equals(form.methodFor(submit)) || override != null;
        if (v == null) {
            v = formContext(form, action, submit, posts, words);
        }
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
            if (!"hidden".equals(f.type()) && !f.attributes().containsKey("disabled")) {
                fieldWords.addAll(words(f.name()));
                fieldWords.add(f.name().toLowerCase(Locale.ROOT).replaceAll("[^a-z]", ""));
            }
        }
        long passwords = form.countPasswordFields();
        boolean changeWords = words.stream().anyMatch(CHANGE_WORDS::contains);
        boolean credentialNames = fieldWords.stream().anyMatch(CREDENTIAL_NAME_WORDS::contains);
        boolean mentionsPassword =
                containsAny(words, PASSWORD_WORDS) || containsAny(fieldWords, PASSWORD_WORDS);
        boolean mentionsEmail =
                containsAny(words, "email", "mail") || containsAny(fieldWords, "email");
        boolean newsletter = words.stream().anyMatch(NEWSLETTER_WORDS::contains);
        // A comment, a review, a message: the form takes a text, and the address beside it is
        // the writer's, asked for empty. "Add comment" with an e-mail field was read as a form
        // that changes the account's address and never sent, which kept the scanner from the
        // one form of a page that stores what a visitor writes. A form that speaks of e-mail
        // itself, or shows an address it already holds, is still one that changes it.
        boolean writersAddress =
                passwords == 0
                        && !mentionsPassword
                        && !containsAny(said, "email", "mail")
                        && takesATextAndAnEmptyAddress(form);
        if (credentialNames
                || (changeWords
                        && (mentionsPassword || (mentionsEmail && !newsletter && !writersAddress)))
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

    private static final String[] PASSWORD_WORDS = {
        "password", "passwd", "pwd", "passwort", "kennwort", "contrasena", "senha", "wachtwoord"
    };

    /**
     * The verdict of a form's action context: its submit control, the action's query and, for a
     * form that changes data, the action's path; and a submit or hidden field named for the action
     * ({@code action=archive}). {@code null} when none names a forbidden verb.
     */
    private static Verdict formContext(
            FormModel form,
            CanonicalUrl action,
            FormModel.Submit submit,
            boolean posts,
            List<String> all) {
        List<String> context = new ArrayList<>();
        if (submit != null) {
            context.addAll(words(submit.name()));
            context.addAll(words(submit.value()));
            context.addAll(words(submit.label()));
            context.addAll(words(submit.id()));
        }
        // Not the form's id or name: one form can hold a "Run cron" and a "Save configuration".
        if (posts) {
            context.addAll(words(action.getPath()));
        }
        String verb = verbIn(context);
        if (verb != null) {
            return contextVerdict(verb, all, "form " + verb);
        }
        List<CanonicalUrl.Param> params = new ArrayList<>(action.getParams());
        if (submit != null && submit.name() != null && !submit.name().isEmpty()) {
            // <button name="action" value="order">Confirm</button>: the submit names the action.
            params.add(
                    new CanonicalUrl.Param(
                            submit.name(), submit.value() == null ? "" : submit.value()));
        }
        for (FormModel.Field f : form.getFields()) {
            if ("hidden".equals(f.type())
                    && !f.attributes().containsKey("disabled")
                    && ACTION_PARAMS.contains(f.name().toLowerCase(Locale.ROOT))) {
                params.add(new CanonicalUrl.Param(f.name(), f.value()));
            }
        }
        return actionContext(params);
    }

    /** Whether the words commit money whatever else they say (pay, purchase, place order ...). */
    private static boolean commits(List<String> words) {
        return commitLink(words) != null
                || words.contains("purchase")
                || words.stream().anyMatch(w -> w.contains("placeorder"));
    }

    /** The payment verdict of words that {@link #commits commit} money. */
    private static Verdict committed(List<String> words) {
        Verdict v = commitLink(words);
        if (v == null) {
            v = payment(words);
        }
        return v != null ? v : new Verdict(RiskClass.PAYMENT, "payment or commitment");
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
        return payment(words);
    }

    /** The payment verdict of the words (whole words and pairs, then run-together words). */
    private static Verdict payment(List<String> words) {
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
        return withMixedCase(dangerous(w), joinedWords(o.value()), joinedWords(o.text()));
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

    /**
     * The text with its percent escapes undone, as the server undoes them before it acts on a path
     * or a parameter: {@code Sign%20Out} names "sign out" and {@code l%C3%B6schen} "löschen". Done
     * twice, for an address escaped again on its way ({@code %2520}). An escape that is not two hex
     * digits stays as written, and bytes that are not UTF-8 become a character no word holds.
     */
    static String percentDecoded(String s) {
        String out = s;
        for (int pass = 0; pass < 2 && out.indexOf('%') >= 0; pass++) {
            String decoded = percentDecodedOnce(out);
            if (decoded.equals(out)) {
                break;
            }
            out = decoded;
        }
        return out;
    }

    private static String percentDecodedOnce(String s) {
        int n = s.length();
        StringBuilder out = new StringBuilder(n);
        byte[] run = new byte[n / 3 + 1];
        int i = 0;
        while (i < n) {
            int length = 0;
            while (i + 2 < n
                    && s.charAt(i) == '%'
                    && Character.digit(s.charAt(i + 1), 16) >= 0
                    && Character.digit(s.charAt(i + 2), 16) >= 0) {
                run[length++] =
                        (byte)
                                (Character.digit(s.charAt(i + 1), 16) * 16
                                        + Character.digit(s.charAt(i + 2), 16));
                i += 3;
            }
            if (length > 0) {
                out.append(new String(run, 0, length, StandardCharsets.UTF_8));
            } else {
                out.append(s.charAt(i++));
            }
        }
        return out.toString();
    }

    private static final java.util.regex.Pattern MARKS = java.util.regex.Pattern.compile("\\p{M}+");

    /**
     * The text with its letters' accents dropped. Marks already apart are dropped before the text
     * is decomposed as well as after: decomposing reorders each run of marks, which takes time
     * quadratic in the run's length (seconds for a field value of 100,000 marks).
     */
    static String unaccented(String s) {
        boolean ascii = true;
        for (int i = 0; i < s.length() && ascii; i++) {
            ascii = s.charAt(i) < 0x80;
        }
        if (ascii) {
            return s;
        }
        String stripped = MARKS.matcher(s).replaceAll("");
        return MARKS.matcher(Normalizer.normalize(stripped, Normalizer.Form.NFD)).replaceAll("");
    }

    /**
     * Splits camelCase and every non-alphanumeric character; undoes percent escapes; drops accents;
     * lower case.
     */
    static List<String> words(String s) {
        List<String> out = new ArrayList<>();
        if (s == null || s.isEmpty()) {
            return out;
        }
        // Löschen, Déconnexion, Cerrar sesión: letters without their accents, so the word lists
        // need no accented forms and a split never cuts a word at an accented letter.
        String plain = unaccented(percentDecoded(s));
        String split =
                plain.replaceAll("([a-z0-9])([A-Z])", "$1 $2")
                        .replaceAll("([A-Z])([A-Z][a-z])", "$1 $2");
        for (String w : split.toLowerCase(Locale.ROOT).split("[^a-z0-9]+")) {
            if (!w.isEmpty()) {
                out.add(w);
            }
        }
        return out;
    }
}
