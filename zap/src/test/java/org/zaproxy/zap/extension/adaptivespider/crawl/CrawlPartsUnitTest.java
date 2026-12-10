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

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** Unit tests of the canonicaliser, risk classifier, form filler and JS extractor. */
class CrawlPartsUnitTest {

    private final Canonicalizer canon = new Canonicalizer();

    // ---------------------------------------------------------------- canonicaliser (rule 3)

    @ParameterizedTest
    @CsvSource({
        "HTTP://Example.TEST:80/a/./b/../c, http://example.test/a/c",
        "https://example.test:443/, https://example.test/",
        "http://example.test, http://example.test/",
        "http://example.test./x, http://example.test/x",
        "http://example.test:8080/x, http://example.test:8080/x",
        "http://example.test/%7euser/%2e%2e/x, http://example.test/x",
        "http://example.test/a%2fb, http://example.test/a%2Fb",
        "http://bücher.test/, http://xn--bcher-kva.test/",
        "http://example.test/a#top, http://example.test/a",
        "http://example.test/a\\b, http://example.test/a/b"
    })
    void canonicalisesLikeABrowser(String in, String out) throws Exception {
        assertThat(canon.canonicalize(in).getRequestUrl(), is(out));
    }

    @Test
    void dedupKeySortsTheQueryAndDropsSessionAndTokenParametersButTheRequestKeepsThem()
            throws Exception {
        CanonicalUrl u =
                canon.canonicalize("http://e.test/p;jsessionid=AB?z=1&sid=9&a=2&nonce=x&_=5");
        assertThat(
                u.getRequestUrl(), is("http://e.test/p;jsessionid=AB?z=1&sid=9&a=2&nonce=x&_=5"));
        assertThat(u.getDedupKey(), is("http://e.test/p?a=2&z=1"));
    }

    @Test
    void routeFragmentsAreKeptOtherFragmentsDropped() throws Exception {
        assertThat(
                canon.canonicalize("http://e.test/#/settings").getDedupKey(),
                is("http://e.test/#/settings"));
        assertThat(canon.canonicalize("http://e.test/#!/a").getRouteFragment(), is("!/a"));
        assertThat(canon.canonicalize("http://e.test/#top").getDedupKey(), is("http://e.test/"));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "http://evil@e.test/",
                "http://e.test@evil.test/",
                "http://user:pw@e.test/",
                "javascript:alert(1)",
                "mailto:a@e.test",
                "data:text/html,x",
                "ftp://e.test/"
            })
    void rejectsUserinfoAndOtherSchemes(String url) {
        assertThrows(Canonicalizer.RejectedUrlException.class, () -> canon.canonicalize(url));
    }

    @Test
    void resolvesRelativeReferences() throws Exception {
        CanonicalUrl base = canon.canonicalize("http://e.test/a/b/c?x=1");
        assertThat(canon.resolve(base, "../d").getRequestUrl(), is("http://e.test/a/d"));
        assertThat(canon.resolve(base, "?y=2").getRequestUrl(), is("http://e.test/a/b/c?y=2"));
        assertThat(
                canon.resolve(base, "//other.test/z").getRequestUrl(), is("http://other.test/z"));
        assertThat(canon.resolve(base, " /sp ace ").getRequestUrl(), is("http://e.test/sp%20ace"));
        assertThrows(
                Canonicalizer.RejectedUrlException.class,
                () -> canon.resolve(base, "//evil@e.test/"));
    }

    @Test
    void originScopeMatchesHostsExactly() throws Exception {
        ScopePolicy scope = ScopePolicy.origin(canon.canonicalize("http://e.test/app/index"));
        assertThat(
                scope.outOfScopeReason(canon.canonicalize("http://e.test/app/x")),
                is((String) null));
        assertThat(scope.outOfScopeReason(canon.canonicalize("http://e.test/other")), is("path"));
        assertThat(
                scope.outOfScopeReason(canon.canonicalize("http://e.test.evil.test/app/")),
                is("origin"));
        assertThat(
                scope.outOfScopeReason(canon.canonicalize("http://evile.test/app/")), is("origin"));
        assertThat(
                scope.outOfScopeReason(canon.canonicalize("http://sub.e.test/app/")), is("origin"));
        assertThat(scope.outOfScopeReason(canon.canonicalize("https://e.test/app/")), is("origin"));
    }

    // ---------------------------------------------------------------- risk classes (rule 6)

    @ParameterizedTest
    @CsvSource({
        "/logout, '', END_SESSION",
        "/user/signOut, '', END_SESSION",
        "/a, Log out, END_SESSION",
        "/disconnect.php, '', END_SESSION",
        "/session/end-session, '', END_SESSION",
        "/items/5/delete, '', DESTRUCTIVE",
        "/deleteItem?id=4, '', DESTRUCTIVE",
        "/x?action=purge, '', DESTRUCTIVE",
        "/account, Cancel account, DESTRUCTIVE",
        "/reset, '', DESTRUCTIVE",
        "/dropdown-menu, '', READ",
        "/removed-items-history, '', READ",
        "/catalogue, Exhibits, READ",
        // Round 6: the verb is where the request names its action (WordPress, DVWA, Moodle ...).
        "/wp-admin/post.php?post=1&action=trash&_wpnonce=a1, Trash, DESTRUCTIVE",
        "/wp-admin/comment.php?action=spamcomment&c=2, Spam, DESTRUCTIVE",
        "/wp-admin/comment.php?action=unapprovecomment&c=2, Unapprove, DESTRUCTIVE",
        "/wp-admin/update.php?action=install-plugin&plugin=x, Install Now, DESTRUCTIVE",
        "/cart/?cancel_order=true&order=1, Cancel, DESTRUCTIVE",
        "/vulnerabilities/view_help.php?clear_log=Clear+Log, '', DESTRUCTIVE",
        "/comment/12/approve?token=abc, Approve, DESTRUCTIVE",
        "/admin/user.php?suspend=12&sesskey=x, '', DESTRUCTIVE",
        "/course/loginas.php?id=1&user=5, Log in as, END_SESSION",
        "/w/index.php?title=Spezial:Abmelden, Abmelden, END_SESSION",
        "/a, Löschen, DESTRUCTIVE",
        "/login/github, Sign in with GitHub, SIGN_IN",
        "/realms/acme/broker/github/login?x=1, GitHub, SIGN_IN",
        // Undoing restores, and one's own cart is an ordinary change.
        "/wp-admin/post.php?post=1&action=untrash&_wpnonce=a1, Restore, READ",
        "/cart/?remove_item=abc&_wpnonce=1, '', CHANGE",
        "/buy/removeitem, Basket item, DESTRUCTIVE",
        // Negative controls: the same verbs outside an action context are reads.
        "/archive/2026/, Archive, READ",
        "/products?clear=all, Clear filters, READ",
        "/blog/installation-guide, Installation guide, READ",
        "/news/1?nonce=abc, Story 1, READ",
        "/x?action=view, '', READ",
        "/banner?do=bannerads, '', READ"
    })
    void classifiesLinks(String path, String text, String expected) throws Exception {
        CanonicalUrl u = canon.canonicalize("http://e.test" + path);
        assertThat(
                new RiskClassifier().classifyLink("GET", u, text, "").riskClass().name(),
                is(expected));
    }

    private static FormModel form(String method, String action, String... fields) {
        List<FormModel.Field> fs = new ArrayList<>();
        for (String f : fields) {
            String[] nt = f.split(":");
            fs.add(
                    new FormModel.Field(
                            "input", nt[1], nt[0], "", false, false, Map.of(), List.of()));
        }
        return new FormModel(method, action, "", "", "", fs, List.of());
    }

    @Test
    void classifiesForms() throws Exception {
        RiskClassifier rc = new RiskClassifier();
        CanonicalUrl a = canon.canonicalize("http://e.test/form");
        assertThat(
                rc.classifyForm(form("get", "", "q:text"), a, null).riskClass(),
                is(RiskClass.READ));
        assertThat(
                rc.classifyForm(form("post", "", "comment:text"), a, null).riskClass(),
                is(RiskClass.CHANGE));
        assertThat(
                rc.classifyForm(form("post", "", "user:text", "pass:password"), a, null)
                        .riskClass(),
                is(RiskClass.SIGN_IN));
        assertThat(
                rc.classifyForm(
                                form(
                                        "post",
                                        "",
                                        "current_password:password",
                                        "new_password:password"),
                                a,
                                null)
                        .riskClass(),
                is(RiskClass.CHANGE_CREDENTIALS));
        assertThat(
                rc.classifyForm(form("post", "", "new_email:email"), a, null).riskClass(),
                is(RiskClass.CHANGE_CREDENTIALS));
        assertThat(
                rc.classifyForm(
                                form("post", "", "email:email"),
                                canon.canonicalize("http://e.test/account/change-email"),
                                null)
                        .riskClass(),
                is(RiskClass.CHANGE_CREDENTIALS));
        FormModel.Submit delete = new FormModel.Submit("op", "Delete", "Delete", "");
        assertThat(
                rc.classifyForm(form("post", "", "id:hidden"), a, delete).riskClass(),
                is(RiskClass.DESTRUCTIVE));
    }

    private static FormModel.Field input(String type, String name, String value, String... attrs) {
        Map<String, String> as = new java.util.HashMap<>();
        for (String at : attrs) {
            as.put(at, "");
        }
        return new FormModel.Field("input", type, name, value, false, false, as, List.of());
    }

    private RiskClass formClass(String action, FormModel.Submit submit, FormModel.Field... fields)
            throws Exception {
        FormModel f = new FormModel("post", action, "", "", "", List.of(fields), List.of(submit));
        return new RiskClassifier()
                .classifyForm(f, canon.canonicalize("http://e.test" + action), submit)
                .riskClass();
    }

    @Test
    void formsNameTheirActionInTheirSubmitOrHiddenFields() throws Exception {
        // bWAPP: <button name="action" value="order">Confirm</button>.
        assertThat(
                formClass(
                        "/bWAPP/tickets.php",
                        new FormModel.Submit("action", "order", "Confirm", ""),
                        input("text", "ticket_quantity", "1")),
                is(RiskClass.PAYMENT));
        // DVWA's guestbook: one form, a Sign and a Clear button.
        FormModel.Field name = input("text", "txtName", "");
        assertThat(
                formClass(
                        "/vulnerabilities/xss_s/",
                        new FormModel.Submit("btnClear", "Clear Guestbook", "", ""),
                        name),
                is(RiskClass.DESTRUCTIVE));
        assertThat(
                formClass(
                        "/vulnerabilities/xss_s/",
                        new FormModel.Submit("btnSign", "Sign Guestbook", "", ""),
                        name),
                is(RiskClass.CHANGE));
        // Gitea: a hidden action=archive; Drupal: op=Run cron.
        assertThat(
                formClass(
                        "/acme/website/settings",
                        new FormModel.Submit("", "", "Yes", ""),
                        input("hidden", "action", "archive")),
                is(RiskClass.DESTRUCTIVE));
        assertThat(
                formClass(
                        "/admin/config/system/cron",
                        new FormModel.Submit("op", "Run cron", "", "")),
                is(RiskClass.DESTRUCTIVE));
    }

    @Test
    void cartsNewslettersAndDisabledFieldsAreOrdinaryChanges() throws Exception {
        FormModel.Field email = input("email", "email", "");
        assertThat(
                formClass(
                        "/newsletter/subscriber/new/",
                        new FormModel.Submit("", "", "Subscribe", ""),
                        email),
                is(RiskClass.CHANGE));
        assertThat(
                formClass(
                        "/checkout/line-item/add",
                        new FormModel.Submit("", "", "Add to shopping cart", ""),
                        input("hidden", "lineItems[1][id]", "x")),
                is(RiskClass.CHANGE));
        // Sylius removes a cart line with a DELETE override.
        assertThat(
                formClass(
                        "/en_US/cart/item/57",
                        new FormModel.Submit("", "", "", ""),
                        input("hidden", "_method", "DELETE")),
                is(RiskClass.CHANGE));
        // Juice Shop: the e-mail is shown in a disabled field; the form sets the username.
        assertThat(
                formClass(
                        "/profile",
                        new FormModel.Submit("", "", "Set Username", ""),
                        input("email", "email", "jim@juice-sh.op", "disabled"),
                        input("text", "username", "")),
                is(RiskClass.CHANGE));
        // Negative control: the same e-mail field, not disabled, on a form that adds one.
        assertThat(
                formClass(
                        "/user/settings/account/email",
                        new FormModel.Submit("", "", "Add Email Address", ""),
                        email),
                is(RiskClass.CHANGE_CREDENTIALS));
        // A DELETE override that is not on a cart stays destructive.
        assertThat(
                formClass(
                        "/repos/7",
                        new FormModel.Submit("", "", "", ""),
                        input("hidden", "_method", "DELETE")),
                is(RiskClass.DESTRUCTIVE));
    }

    @Test
    void aReadOnlyCrawlRefusesGetsThatCarryAnAntiCsrfToken() throws Exception {
        RiskClassifier readOnly =
                new RiskClassifier(ActionPolicy.of(ActionPolicy.Mode.READ_ONLY, List.of()));
        CanonicalUrl guarded =
                canon.canonicalize("http://e.test/wp-admin/admin.php?page=x&_wpnonce=1a2b");
        CanonicalUrl plain = canon.canonicalize("http://e.test/wp-admin/admin.php?page=x");
        RiskClassifier.Verdict v = readOnly.classifyLink("GET", guarded, "Do it", "");
        assertThat(v.riskClass(), is(RiskClass.READ));
        assertThat(v.allowed(), is(false));
        assertThat(readOnly.classifyLink("GET", plain, "Do it", "").allowed(), is(true));
        assertThat(
                new RiskClassifier().classifyLink("GET", guarded, "Do it", "").allowed(), is(true));
    }

    @ParameterizedTest
    @CsvSource({
        "trashcomment, trash",
        "deleteall, ",
        "clearance, ",
        "installation, ",
        "cancelled, ",
        "banner, ",
        "ban, ban",
        "gc, gc",
        "unapprove, unapprove",
        "untrash, "
    })
    void verbsMatchAloneOrRunTogetherWithANoun(String word, String verb) {
        assertThat(RiskClassifier.verbIn(List.of(word)), is(verb));
    }

    @Test
    void wordsDropAccents() {
        assertThat(RiskClassifier.words("Löschen Déconnexion"), contains("loschen", "deconnexion"));
    }

    // ---------------------------------------------------------------- form filling (rule 8)

    private static FormModel.Field field(String type, String name, Map<String, String> attrs) {
        return new FormModel.Field(
                "input", type, name, "", attrs.containsKey("required"), false, attrs, List.of());
    }

    @Test
    void fillsByTypeAndConstraintsDeterministically() {
        List<FormModel.Field> fields =
                List.of(
                        field("email", "e", Map.of()),
                        field("number", "n", Map.of("min", "18", "max", "99")),
                        field("text", "zip", Map.of("pattern", "[0-9]{4}")),
                        field("text", "code", Map.of("pattern", "[A-Z]{2}-\\d{3}")),
                        field("text", "short", Map.of("maxlength", "3")),
                        field("text", "long", Map.of("minlength", "12")),
                        field("date", "d", Map.of("min", "2027-02-01")),
                        field("checkbox", "terms", Map.of("required", "")),
                        field("checkbox", "spam", Map.of()),
                        field("password", "pw", Map.of()),
                        new FormModel.Field(
                                "input", "hidden", "csrf", "tok", false, false, Map.of(),
                                List.of()),
                        new FormModel.Field(
                                "select",
                                "select",
                                "country",
                                "",
                                false,
                                false,
                                Map.of(),
                                List.of(
                                        new FormModel.Option("", "-- choose --", false),
                                        new FormModel.Option("au", "Australia", false),
                                        new FormModel.Option("nz", "NZ", false))));
        FormModel form = new FormModel("post", "/f", "", "", "", fields, List.of());
        FormFiller filler = new FormFiller();
        Map<String, String> v =
                filler.fill(form, null, 1L, 0).stream()
                        .collect(
                                Collectors.toMap(
                                        CanonicalUrl.Param::name, CanonicalUrl.Param::value));
        assertThat(v.get("e").contains("@"), is(true));
        assertThat(v.get("n"), is("18"));
        assertThat(v.get("zip").matches("[0-9]{4}"), is(true));
        assertThat(v.get("code").matches("[A-Z]{2}-\\d{3}"), is(true));
        assertThat(v.get("short").length() <= 3, is(true));
        assertThat(v.get("long").length() >= 12, is(true));
        assertThat(v.get("d"), is("2027-02-01"));
        assertThat(v.get("terms"), is("on"));
        assertThat(v.containsKey("spam"), is(false));
        assertThat(v.containsKey("pw"), is(false));
        assertThat(v.get("csrf"), is("tok"));
        assertThat(v.get("country"), is("au"));
        assertThat(filler.fill(form, null, 1L, 0), equalTo(filler.fill(form, null, 1L, 0)));
        Map<String, String> retry =
                filler.fill(form, null, 1L, 1).stream()
                        .collect(
                                Collectors.toMap(
                                        CanonicalUrl.Param::name, CanonicalUrl.Param::value));
        assertThat(retry.get("country"), is("nz"));
        assertThat(retry.get("n"), is("19"));
        assertThat(retry, not(equalTo(v)));
    }

    // ---------------------------------------------------------------- JavaScript and others

    @Test
    void findsEndpointsWhereTheyAreUsed() throws Exception {
        List<String> found = new ArrayList<>();
        DiscoverySource.Sink sink =
                new DiscoverySource.Sink() {
                    @Override
                    public void link(
                            CanonicalUrl base,
                            String reference,
                            String source,
                            String text,
                            String labels) {
                        found.add("GET " + reference);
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
                        found.add("NOTE " + method + " " + reference);
                    }
                };
        JsExtractor.extract(
                canon.canonicalize("http://e.test/app.js"),
                "fetch(\"/api/a\"); axios.get('/api/b'); $.post('/api/c', {});"
                        + " xhr.open('PUT', '/api/d'); window.location = '/next';"
                        + " const t = `/api/${id}/x`; var p = '/static/img/logo';"
                        + " fetch('/graphql');\n//# sourceMappingURL=app.js.map",
                sink);
        assertThat(
                found,
                contains(
                        "GET /api/a",
                        "GET /api/b",
                        "NOTE POST /api/c",
                        "NOTE PUT /api/d",
                        "GET /next",
                        "GET /static/img/logo",
                        "NOTE POST /graphql",
                        "GET app.js.map"));
    }

    @ParameterizedTest
    @CsvSource({"5, 5000", "0, 0", "-1, -1", "soon, -1", "'', -1"})
    void readsRetryAfterSeconds(String value, long millis) {
        assertThat(Crawler.retryAfterMillis(value, 0), is(millis));
    }

    @Test
    void readsRetryAfterDates() {
        String inTenSeconds =
                java.time.format.DateTimeFormatter.RFC_1123_DATE_TIME.format(
                        java.time.ZonedDateTime.now(java.time.ZoneOffset.UTC).plusSeconds(10));
        long ms = Crawler.retryAfterMillis(inTenSeconds, System.currentTimeMillis());
        assertThat(ms > 8000 && ms <= 10_000, is(true));
    }

    @Test
    void patternGeneratorCoversCommonPatterns() {
        for (String p :
                List.of(
                        "[0-9]{4}",
                        "[A-Z]{2}-\\d{3}",
                        "\\d{3}-\\d{4}",
                        "(ab|cd)+x?",
                        "[^0-9]{3}",
                        "[a-z0-9._%+-]+@[a-z]+\\.[a-z]{2,}")) {
            String g = PatternGenerator.generate(p);
            assertThat(p, g != null && g.matches(p), is(true));
        }
    }
}
