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

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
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
                canon.canonicalize(
                        "http://e.test/p;jsessionid=AB?z=1&sid=9f3a7c21d4e8b6&a=2&nonce=x&_=5");
        assertThat(
                u.getRequestUrl(),
                is("http://e.test/p;jsessionid=AB?z=1&sid=9f3a7c21d4e8b6&a=2&nonce=x&_=5"));
        assertThat(u.getDedupKey(), is("http://e.test/p?a=2&z=1"));
    }

    @Test
    void secretsAreMaskedInWhatIsRecordedOfARequest() {
        // Names that hold a secret, and some that do not.
        for (String name :
                List.of(
                        "password",
                        "user_password",
                        "pwd",
                        "api_key",
                        "apiKey",
                        "accessToken",
                        "csrf_token",
                        "_wpnonce",
                        "PHPSESSID",
                        "sid",
                        "key",
                        "client_secret")) {
            assertThat(name, Redactor.isSecretName(name), is(true));
        }
        for (String name : List.of("username", "q", "page", "id", "author", "keyword", "sortKey")) {
            assertThat(name, Redactor.isSecretName(name), is(false));
        }
        // A URL: query values, path parameters and tokens in the path.
        assertThat(
                Redactor.url("http://a.test/p?user=al&password=s3cret&token=abc123def"),
                is("http://a.test/p?user=al&password=[redacted]&token=[redacted]"));
        assertThat(
                Redactor.url("http://a.test/cart;jsessionid=9F2A7C?x=1"),
                is("http://a.test/cart;jsessionid=[redacted]?x=1"));
        assertThat(
                Redactor.url("http://a.test/admin/pages/task:copy/admin-nonce:3d9f0b2a7c1e"),
                is("http://a.test/admin/pages/task:copy/admin-nonce:[redacted]"));
        assertThat(
                Redactor.url("GET http://a.test/r?next=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig1"),
                is("GET http://a.test/r?next=[redacted]"));
        // An empty value shows the field is there and stays.
        assertThat(
                Redactor.url("http://a.test/login?user=&password="),
                is("http://a.test/login?user=&password="));
        // Bodies, by their media type.
        assertThat(
                Redactor.body(
                        "application/x-www-form-urlencoded", "name=al&csrf_token=xyz&pwd=&n=2"),
                is("name=al&csrf_token=[redacted]&pwd=&n=2"));
        assertThat(
                Redactor.body(
                        "application/json; charset=utf-8",
                        "{\"user\":\"al\",\"apiKey\":\"k-123\",\"nested\":{\"password\":\"p\","
                                + "\"count\":3},\"token\":12345}"),
                is(
                        "{\"user\":\"al\",\"apiKey\":\"[redacted]\",\"nested\":{\"password\":"
                                + "\"[redacted]\",\"count\":3},\"token\":\"[redacted]\"}"));
        assertThat(
                Redactor.body(
                        "multipart/form-data; boundary=b",
                        "--b\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nal\r\n"
                                + "--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n"
                                + "hunter2\r\n--b--\r\n"),
                is(
                        "--b\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nal\r\n"
                                + "--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n"
                                + "[redacted]\r\n--b--\r\n"));
        // A text/plain form sends its pairs one to a line, and a script may name no type at all:
        // a body is masked by what it holds. Text that holds no pair is kept as it is.
        assertThat(Redactor.body("text/plain", "password=hunter2"), is("password=[redacted]"));
        assertThat(
                Redactor.body("text/plain", "my password is hunter2"),
                is("my password is hunter2"));
    }

    @Test
    void aRetriedLeadKeepsItsPlaceInTheFrontier() throws Exception {
        // A request that timed out is sent again before the instances of templates already
        // fetched, as the first time: its own template still has none.
        Frontier frontier = new Frontier(7);
        for (int i = 0; i < 20; i++) {
            frontier.add(
                    Lead.get(canon.canonicalize("http://a.test/p" + i), "link", -1, 1, "", ""),
                    false);
        }
        frontier.add(
                Lead.get(canon.canonicalize("http://a.test/report"), "link", -1, 1, "", ""), true);
        java.util.function.Predicate<Lead> isNovel = l -> l.url.getPath().equals("/report");
        Lead sent = frontier.poll(isNovel);
        assertThat(sent.url.getPath(), is("/report"));
        sent.leftBefore = true;
        // When
        Lead retry = sent.copyForRetry();
        frontier.putBack(retry);
        // Then
        assertThat(retry.novel, is(true));
        assertThat(retry.leftBefore, is(true));
        assertThat(frontier.poll(isNovel), is(retry));
    }

    @Test
    void theFrontierLeavesTheLeadsOfAClosedHostWhereTheyAre() throws Exception {
        Frontier frontier = new Frontier(7);
        for (int i = 0; i < 500; i++) {
            frontier.add(
                    Lead.get(canon.canonicalize("http://a.test/p" + i), "link", -1, 1, "", ""),
                    true);
        }
        frontier.add(Lead.get(canon.canonicalize("http://b.test/q"), "link", -1, 2, "", ""), true);
        // When
        Lead lead = frontier.poll(l -> true, java.util.Set.of("http://a.test"));
        // Then: b's lead, taken without taking out any of a's.
        assertThat(lead.url.getRequestUrl(), is("http://b.test/q"));
        assertThat(frontier.polls, is(1));
        assertThat(frontier.size(), is(500));
        // Every host closed: nothing is taken.
        assertThat(frontier.poll(l -> true, java.util.Set.of("http://a.test")), is(nullValue()));
        assertThat(frontier.polls, is(1));
    }

    @Test
    void aShortNumberIsKeptOnceOnePageListsTwoOfThemForItsName() throws Exception {
        Canonicalizer c = new Canonicalizer();
        // One URL alone: dropped, as a short session ID handed out on each visit must be.
        assertThat(
                c.canonicalize("http://e.test/talk?sid=12").getDedupKey(),
                is("http://e.test/talk"));
        // The page of one visit has one value, in all its links.
        c.notePage("<a href=\"/a?sid=7\">a</a> <a href=\"/b?x=1&amp;sid=7\">b</a>");
        assertThat(
                c.canonicalize("http://e.test/talk?sid=12").getDedupKey(),
                is("http://e.test/talk"));
        // A listing of two talks: sid names pages.
        c.notePage("<a href=\"/talk?sid=12\">A</a> <a href=\"/talk?x=1&amp;sid=13\">B</a>");
        assertThat(
                c.canonicalize("http://e.test/talk?sid=12").getDedupKey(),
                is("http://e.test/talk?sid=12"));
        assertThat(
                c.canonicalize("http://e.test/talk?sid=13").getDedupKey(),
                is("http://e.test/talk?sid=13"));
        // Still dropped: a long token, a time in seconds, and the same number for another name.
        assertThat(
                c.canonicalize("http://e.test/p?sid=4f9a2c7e1b3d5a6f&a=1").getDedupKey(),
                is("http://e.test/p?a=1"));
        assertThat(
                c.canonicalize("http://e.test/p?sid=1702400000&a=1").getDedupKey(),
                is("http://e.test/p?a=1"));
        assertThat(
                c.canonicalize("http://e.test/p?session=12&a=1").getDedupKey(),
                is("http://e.test/p?a=1"));
        // A name ZAP was given as a session token stays dropped whatever a page shows.
        Canonicalizer zap = new Canonicalizer(List.of("sid"));
        zap.notePage("<a href=\"/talk?sid=12\">A</a> <a href=\"/talk?sid=13\">B</a>");
        assertThat(
                zap.canonicalize("http://e.test/talk?sid=12").getDedupKey(),
                is("http://e.test/talk"));
    }

    @Test
    void theBrowserTellsItsPageByTheDedupKeyItHasNow() throws Exception {
        // The lead was keyed before a later page proved sid names pages.
        Canonicalizer c = new Canonicalizer();
        CanonicalUrl page = c.canonicalize("http://e.test/talk?sid=1");
        c.notePage("<a href=\"/talk?sid=1\">A</a> <a href=\"/talk?sid=2\">B</a>");
        assertThat(BrowserSource.isSameDocument(c, "http://e.test/talk?sid=1", page), is(true));
        assertThat(BrowserSource.isSameDocument(c, "http://e.test/talk?sid=2", page), is(false));
    }

    @Test
    void sessionLikeNamesAreDroppedOnlyWhenTheirValueLooksLikeAnIdOrATime() throws Exception {
        // U2: a value that is a word is content, not a session or a buster.
        assertThat(
                canon.canonicalize("http://e.test/conference?session=keynote").getDedupKey(),
                is("http://e.test/conference?session=keynote"));
        assertThat(
                canon.canonicalize("http://e.test/conference?session=workshop").getDedupKey(),
                is("http://e.test/conference?session=workshop"));
        assertThat(
                canon.canonicalize("http://e.test/schedule?sid=main-hall").getDedupKey(),
                is("http://e.test/schedule?sid=main-hall"));
        assertThat(
                canon.canonicalize("http://e.test/reset?token=expired").getDedupKey(),
                is("http://e.test/reset?token=expired"));
        // Numbers, IDs, long tokens and times are still dropped: a new short sid on every visit
        // is a session, and one URL cannot tell it from a sid that names a page.
        assertThat(
                canon.canonicalize("http://e.test/schedule?sid=12").getDedupKey(),
                is("http://e.test/schedule"));
        assertThat(
                canon.canonicalize("http://e.test/p?sid=4f9a2c7e1b3d5a6f&a=1").getDedupKey(),
                is("http://e.test/p?a=1"));
        assertThat(
                canon.canonicalize("http://e.test/p?session=Zx81kQ_p02LmA7vB&a=1").getDedupKey(),
                is("http://e.test/p?a=1"));
        assertThat(
                canon.canonicalize("http://e.test/p?token=eyJhbGciOiJIUzI1NiJ9xyz&a=1")
                        .getDedupKey(),
                is("http://e.test/p?a=1"));
        assertThat(
                canon.canonicalize("http://e.test/p?ts=1702400000&a=1").getDedupKey(),
                is("http://e.test/p?a=1"));
        assertThat(
                canon.canonicalize("http://e.test/p?timestamp=2026-12-12T10:00:00Z&a=1")
                        .getDedupKey(),
                is("http://e.test/p?a=1"));
        // Names that are never content stay dropped whatever the value.
        assertThat(
                canon.canonicalize("http://e.test/p?_=5&rand=7&nonce=x&csrf=y&a=1").getDedupKey(),
                is("http://e.test/p?a=1"));
        assertThat(
                canon.canonicalize("http://e.test/p;jsessionid=AB?phpsessid=1&a=1").getDedupKey(),
                is("http://e.test/p?a=1"));
    }

    @Test
    void aSessionNameZapWasGivenIsDroppedWhateverItsValue() throws Exception {
        // A name the user gave ZAP as a session token is one, even with a word for a value.
        Canonicalizer withZapNames = new Canonicalizer(List.of("Session"));
        assertThat(
                withZapNames.canonicalize("http://e.test/p?session=keynote&a=1").getDedupKey(),
                is("http://e.test/p?a=1"));
    }

    @Test
    void slugsWithWordsAreNotRandomIds() {
        // U3: these were RANDOM (entropy 3.46 to 3.95), so siblings became one template.
        for (String slug :
                List.of(
                        "privacy-policy-2024",
                        "cookie-policy-2024",
                        "refund-policy-2024",
                        "annual-report-2023",
                        "Annual-Report-2023",
                        "summer_sale_2024x")) {
            assertThat(slug, ValueClass.of(slug), is(nullValue()));
        }
        // Random IDs stay random, with or without a separator.
        for (String id :
                List.of(
                        "8f3kd92jf83ks0a1",
                        "x7Kq9-mZ2pL4wR8t",
                        "aB3dEf9-hIj2kLm0",
                        "q8x2m9k4z7w3-a-b")) {
            assertThat(id, ValueClass.of(id), is(ValueClass.RANDOM));
        }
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
        "/banner?do=bannerads, '', READ",
        // Percent-encoded separators and letters: the server decodes them before it acts.
        "/app/Sign%20Out.aspx, '', END_SESSION",
        "/index.php?cmd=Log%20Off, '', END_SESSION",
        "/x?action=log%20out, '', END_SESSION",
        "/x?action=close%20account, '', DESTRUCTIVE",
        "/artikel/l%C3%B6schen/5, '', DESTRUCTIVE",
        "/app/Sign%2520Out.aspx, '', END_SESSION",
        "/docs/100%25-cotton, Care guide, READ",
        "/files/report%20final.pdf, Report, READ",
        // A word that only starts with "cart" is not a cart: deleting it is not a cart change.
        "/cartoons/42/delete, Delete, DESTRUCTIVE",
        "/cartridges/7/remove, Remove, DESTRUCTIVE",
        "/cart-items/3/remove, Remove, CHANGE",
        "/cartitem/3/remove, Remove, CHANGE",
        "/minicart/remove/3, Remove, CHANGE"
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
    void aNewsletterBoxOrAnAddFieldDoesNotMakeACheckoutAnOrdinaryChange() throws Exception {
        // A checkout step with a newsletter opt-in still commits the order.
        assertThat(
                formClass(
                        "/checkout",
                        new FormModel.Submit("", "", "Confirm", ""),
                        input("checkbox", "newsletter", "1"),
                        input("text", "qty", "")),
                is(RiskClass.PAYMENT));
        assertThat(
                formClass(
                        "/payment/process",
                        new FormModel.Submit("", "", "Continue", ""),
                        input("hidden", "newsletter", "0")),
                is(RiskClass.PAYMENT));
        // Subscribing on a page that also pays is a payment.
        assertThat(
                formClass(
                        "/checkout/subscribe",
                        new FormModel.Submit("", "", "Subscribe", ""),
                        input("hidden", "newsletter", "1")),
                is(RiskClass.PAYMENT));
        // "add" as the name of some field, with a cart id carried along, is not adding to a cart.
        assertThat(
                formClass(
                        "/checkout/confirm",
                        new FormModel.Submit("", "", "Continue", ""),
                        input("hidden", "add", "1"),
                        input("hidden", "cart_id", "77")),
                is(RiskClass.PAYMENT));
        // Controls: the newsletter form and the add-to-cart form stay ordinary changes.
        assertThat(
                formClass(
                        "/newsletter/subscribe",
                        new FormModel.Submit("", "", "Subscribe", ""),
                        input("email", "email", "")),
                is(RiskClass.CHANGE));
        assertThat(
                formClass(
                        "/checkout/cart/add",
                        new FormModel.Submit("", "", "Add to cart", ""),
                        input("hidden", "product", "5")),
                is(RiskClass.CHANGE));
    }

    @ParameterizedTest
    @CsvSource({
        // A change verb opening a segment that acts on an object.
        "/1/sales/invoices/27/duplicate, true",
        "/admin/shaare/412/pin?token=6f1c2b9a0e4d7f38c5a1, true",
        "/discussion/bookmark/77/Kq2Jx7Vh9PbW, true",
        "/kobo_auth/generate_auth_token/1, true",
        "/basket/add/?sku=8CF08E5, true",
        "/hub/spawn/alice, true",
        // A one-time value in the path, and a one-letter action parameter.
        "/admin/pages/blog/trip/task:copy/admin-nonce:3d9f0b2a7c1e4d5869ab, true",
        "/cart.php?a=add&pid=3, true",
        // Reads: a form, a page about the verb, a post, an add-on list, a version.
        "/users/add, false",
        "/install/linux/, false",
        "/docs/add-ons/install, false",
        "/2026/12/12/update-on-the-project/, false",
        "/switch/games, false",
        "/install/?os=linux, false",
        "/cart.php?a=view, false",
        "/blog/tag/token:list, false",
        "/news/save-the-date-for-the-launch/2, false"
    })
    void aReadOnlyCrawlRefusesGetsWhosePathActsOnSomething(String path, boolean refused)
            throws Exception {
        CanonicalUrl url = canon.canonicalize("http://e.test" + path);
        assertThat(path, RiskClassifier.readOnlyRefusal(url) != null, is(refused));
        // The path rule alone: the one-letter action parameter is a rule of the query.
        assertThat(
                RiskClassifier.pathActionRefusal(url) != null,
                is(refused && !path.contains("?a=")));
    }

    @ParameterizedTest
    @CsvSource({
        // Round 9: a framework's anti-CSRF value, a parameter named for its action, a resend.
        "'/action/groups/featured?guid=356&action_type=feature&__elgg_ts=1765612800&__elgg_token=Kq2Jx7Vh9PbW', true",
        "'/serendipity_admin.php?serendipity[adminAction]=approve&serendipity[id]=42', true",
        "'/users/invite/01JF8Q4Z3K7M2N5P6R8S9T0V1W/resend', true",
        "'/wp-admin/edit.php?bulk_action=trash&post=4', true",
        "'/Account/Profile?__RequestVerificationToken=CfDJ8Kq2Jx7Vh9PbW', true",
        "'/topics/12?__elgg_token=Kq2Jx7Vh9PbW', true",
        // Reads: Tomcat's nonce on every link, an action parameter that views, a page about
        // resending, jQuery's cache buster.
        "'/manager/html/sessions?path=/shop&org.apache.catalina.filters.CSRF_NONCE=2C9F0B1A', false",
        "'/serendipity_admin.php?serendipity[adminAction]=view', false",
        "'/account/resend-confirmation', false",
        "'/search?q=jQuery&_=1765612800', false"
    })
    void aReadOnlyCrawlRefusesGetsAFrameworkMarksAsActions(String path, boolean refused)
            throws Exception {
        CanonicalUrl url = canon.canonicalize("http://e.test" + path);
        assertThat(path, RiskClassifier.readOnlyRefusal(url) != null, is(refused));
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

    private static Map<String, String> filled(FormModel form, int attempt) {
        return new FormFiller()
                .fill(form, null, 1L, attempt).stream()
                        .collect(
                                Collectors.toMap(
                                        CanonicalUrl.Param::name, CanonicalUrl.Param::value));
    }

    @Test
    void keepsTheValuesAFormWasServedWithInTypedFields() {
        // A profile form: sending it back must not replace the account's address and number.
        FormModel form =
                new FormModel(
                        "post",
                        "/settings/profile",
                        "",
                        "",
                        "",
                        List.of(
                                input("email", "email", "me@real.example"),
                                input("tel", "phone", "+61 7 4000 0000"),
                                input("url", "site", "https://real.example/me"),
                                input("number", "seats", "4"),
                                input("date", "born", "1990-05-17"),
                                input("time", "at", "09:30"),
                                input("color", "tint", "#aabbcc"),
                                input("email", "backup", "")),
                        List.of());
        Map<String, String> v = filled(form, 0);
        assertThat(v.get("email"), is("me@real.example"));
        assertThat(v.get("phone"), is("+61 7 4000 0000"));
        assertThat(v.get("site"), is("https://real.example/me"));
        assertThat(v.get("seats"), is("4"));
        assertThat(v.get("born"), is("1990-05-17"));
        assertThat(v.get("at"), is("09:30"));
        assertThat(v.get("tint"), is("#aabbcc"));
        // An empty field is still filled, and a retry still tries other values.
        assertThat(v.get("backup").endsWith("@example.com"), is(true));
        assertThat(filled(form, 1).get("email").endsWith("@example.com"), is(true));
    }

    @Test
    void keepsAServedNumberOnlyInsideItsRange() {
        Map<String, String> range = new java.util.HashMap<>();
        range.put("min", "10");
        range.put("max", "20");
        FormModel form =
                new FormModel(
                        "post",
                        "/f",
                        "",
                        "",
                        "",
                        List.of(
                                new FormModel.Field(
                                        "input", "number", "in", "15", false, false, range,
                                        List.of()),
                                new FormModel.Field(
                                        "input", "number", "out", "99", false, false, range,
                                        List.of()),
                                new FormModel.Field(
                                        "input", "number", "junk", "abc", false, false, range,
                                        List.of())),
                        List.of());
        Map<String, String> v = filled(form, 0);
        assertThat(v.get("in"), is("15"));
        assertThat(v.get("out"), is("10"));
        assertThat(v.get("junk"), is("10"));
    }

    @Test
    void confirmFieldsPairOnlyFieldsAUserTypes() {
        // __VIEWSTATE2, id2, page_check: served values that only look like confirm fields.
        FormModel form =
                new FormModel(
                        "post",
                        "/f",
                        "",
                        "",
                        "",
                        List.of(
                                input("hidden", "__VIEWSTATE", "first"),
                                input("hidden", "__VIEWSTATE2", "second"),
                                input("hidden", "id", "7"),
                                input("hidden", "id2", "9"),
                                new FormModel.Field(
                                        "input",
                                        "checkbox",
                                        "agree",
                                        "yes",
                                        false,
                                        true,
                                        Map.of(),
                                        List.of()),
                                new FormModel.Field(
                                        "input",
                                        "checkbox",
                                        "agree2",
                                        "also",
                                        false,
                                        true,
                                        Map.of(),
                                        List.of()),
                                input("email", "email", ""),
                                input("email", "email_confirm", "")),
                        List.of());
        Map<String, String> v = filled(form, 0);
        assertThat(v.get("__VIEWSTATE"), is("first"));
        assertThat(v.get("__VIEWSTATE2"), is("second"));
        assertThat(v.get("id"), is("7"));
        assertThat(v.get("id2"), is("9"));
        assertThat(v.get("agree2"), is("also"));
        // Control: a typed confirm field still repeats its partner.
        assertThat(v.get("email_confirm"), is(v.get("email")));
    }

    // ---------------------------------------------------------------- JavaScript and others

    private List<String> endpoints(String js) throws Exception {
        List<String> found = new ArrayList<>();
        JsExtractor.extract(
                canon.canonicalize("http://e.test/app.js"),
                js,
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
                });
        return found;
    }

    @Test
    void readsTheMethodACallNamesAfterItsAddress() throws Exception {
        assertThat(
                endpoints(
                        "fetch('/api/a', {method: 'DELETE'});"
                                + " fetch(\"/api/b\", {\n  headers: h,\n  method: \"post\", body: b});"
                                + " $.ajax('/api/c', {type: 'POST', data: d});"
                                + " $.ajax('/api/d', {method: 'PUT'});"
                                + " axios('/api/e', {method: 'patch'});"
                                + " axios.request('/api/f', {method: 'delete'});"
                                + " fetch('/api/g', {method: `POST`});"),
                contains(
                        "NOTE DELETE /api/a",
                        "NOTE POST /api/b",
                        "NOTE POST /api/c",
                        "NOTE PUT /api/d",
                        "NOTE PATCH /api/e",
                        "NOTE DELETE /api/f",
                        "NOTE POST /api/g"));
    }

    @Test
    void readsTheMethodOfASettingsObjectThatHoldsTheAddress() throws Exception {
        assertThat(
                endpoints(
                        "$.ajax({url: '/api/a', type: 'POST', data: d});"
                                + " $.ajax({type: \"DELETE\", url: \"/api/b\"});"
                                + " axios({method: 'put', url: '/api/c'});"
                                + " $.ajax({url: '/api/d', dataType: 'json'});"
                                + " $.ajax({url: '/api/e', type: verb});"
                                + " var cfg = {url: '/api/f', type: 'rss'};"
                                + " load({url: '/api/g', success: function (r) { go({method: 'POST'}); }});"
                                + " var imageUrl = '/api/h'; var o = {baseurl: '/api/i', method: 'POST'};"),
                contains(
                        "NOTE POST /api/a",
                        "NOTE DELETE /api/b",
                        "NOTE PUT /api/c",
                        "GET /api/d",
                        "NOTE UNKNOWN /api/e",
                        "GET /api/f",
                        "GET /api/g",
                        "GET /api/h",
                        "GET /api/i"));
    }

    @Test
    void doesNotCallAnAddressItCannotTellTheMethodOf() throws Exception {
        // The options are a variable, or the method is: the request may change something.
        assertThat(
                endpoints(
                        "fetch('/api/a', opts); fetch('/api/b', {method: verb});"
                                + " $.ajax('/api/c', settings); axios('/api/d', {method});"
                                + " fetch('/api/e', {...defaults, body: b});"),
                contains(
                        "NOTE UNKNOWN /api/a",
                        "NOTE UNKNOWN /api/b",
                        "NOTE UNKNOWN /api/c",
                        "NOTE UNKNOWN /api/d",
                        "NOTE UNKNOWN /api/e"));
    }

    @Test
    void stillReadsCallsThatOnlyRead() throws Exception {
        // No options, options without a method, an explicit GET, and a method named elsewhere.
        assertThat(
                endpoints(
                        "fetch('/api/a'); fetch('/api/b', {credentials: 'same-origin'});"
                                + " fetch('/api/c', {method: 'GET', headers: {'X-A': '1'}});"
                                + " $.ajax('/api/d', {dataType: 'json'});"
                                + " $.ajax('/api/e', {type: 'get'});"
                                + " fetch('/api/f').then(r => save({method: 'POST'}));"
                                + " axios('/api/g', {params: {method: 'x'}, timeout: 5});"
                                + " fetch('/api/h', {\n});"
                                // A method named deeper in the options, or by a key that is not
                                // this call's, is not the call's method.
                                + " axios('/api/j', {params: {method: 'POST'}, timeout: 5});"
                                + " fetch('/api/k', {headers: {'method': 'DELETE'}});"
                                + " fetch('/api/l', {type: 'POST'});"
                                + " fetch('/api/m', {headers: {a: 1, method: 'DELETE'}});"),
                contains(
                        "GET /api/a",
                        "GET /api/b",
                        "GET /api/c",
                        "GET /api/d",
                        "GET /api/e",
                        "GET /api/f",
                        "GET /api/g",
                        "GET /api/h",
                        "GET /api/j",
                        "GET /api/k",
                        "GET /api/l",
                        "GET /api/m"));
    }

    @Test
    void boundsTheLookAheadOnAHugeOptionsObject() throws Exception {
        // An options object that never closes within the window: the method cannot be told.
        String js =
                "fetch('/api/a', {headers: {"
                        + "'X-A': '1', ".repeat(5000)
                        + "}, method: 'POST'});";
        assertThat(endpoints(js).get(0), is("NOTE UNKNOWN /api/a"));
    }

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

    // ------------------------------------------------- the reader of scripts in Rust (JsExtractor)

    private static final CanonicalUrl SCRIPT_BASE = scriptBase();

    private static CanonicalUrl scriptBase() {
        try {
            return new Canonicalizer().canonicalize("http://site.test/app.js");
        } catch (Canonicalizer.RejectedUrlException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Every call a reading made to the sink, in order. */
    private static List<String> calls(List<String> scripts, boolean batch) {
        List<String> calls = new ArrayList<>();
        DiscoverySource.Sink sink = recording(calls);
        int longLiterals = 0;
        if (batch) {
            longLiterals = JsExtractor.extract(SCRIPT_BASE, scripts, sink);
        } else {
            for (String s : scripts) {
                longLiterals += JsExtractor.extract(SCRIPT_BASE, s, sink);
            }
        }
        calls.add("long " + longLiterals);
        return calls;
    }

    private static DiscoverySource.Sink recording(List<String> calls) {
        return new DiscoverySource.Sink() {
            @Override
            public void link(
                    CanonicalUrl base,
                    String reference,
                    String source,
                    String text,
                    String labels) {
                calls.add(String.join("|", "link", reference, source, text, labels));
            }

            @Override
            public void form(CanonicalUrl base, FormModel form, String source) {
                calls.add("form");
            }

            @Override
            public void note(
                    CanonicalUrl base, String reference, String method, String source, String why) {
                calls.add(String.join("|", "note", reference, method, source, why));
            }

            @Override
            public void gap(String kind, String target, String reason) {
                calls.add(String.join("|", "gap", kind, target, reason));
            }
        };
    }

    private static final List<String> PAGE_SCRIPTS =
            List.of(
                    "fetch('/api/a'); $.ajax({url: '/api/b', type: 'POST'})",
                    "",
                    "x.open('PUT', '/api/c'); var p = '/static/app.js'",
                    "location.href = '/next'; var long = '" + "a".repeat(2049) + "'",
                    "fetch('/api/a')");

    @Test
    void aPageOfScriptsReadInOneRequestGivesWhatEachScriptGivesInTurn() {
        List<String> one = calls(PAGE_SCRIPTS, false);
        assertThat(calls(PAGE_SCRIPTS, true), is(equalTo(one)));
        // Each script is read on its own: the same address in two scripts is told twice.
        assertThat(
                one,
                contains(
                        "link|/api/a|js||",
                        "note|/api/b|POST|js|api call not made (POST)",
                        "note|/api/c|PUT|js|api call not made (PUT)",
                        "link|/static/app.js|js||",
                        "link|/next|js||",
                        "link|/api/a|js||",
                        "long 1"));
        // The copy that read them waits for the next page.
        assertThat(JsExtractor.copies() > 0, is(true));
    }

    @Test
    void textOutsideLatin1IsReadAsItIs() {
        // A chunk that starts outside Latin-1, one that ends a long run of ASCII, and a lone
        // surrogate, which a Java string can hold: each address comes back unit for unit.
        String han = "\u4e2d";
        assertThat(
                calls(
                        List.of(
                                han + ";fetch('https://h/" + han + "\u00e9\ud83d\ude00')",
                                "x".repeat(8190) + ";fetch('https://h/" + han + "')",
                                "fetch('https://h/\ud800x')",
                                "fetch('https://h/\u00ff')",
                                // A last chunk with no character in Latin-1.
                                "x".repeat(8192 - 22) + "//# sourceMappingURL=a" + han.repeat(5)),
                        true),
                contains(
                        "link|https://h/" + han + "\u00e9\ud83d\ude00|js||",
                        "link|https://h/" + han + "|js||",
                        "link|https://h/\ud800x|js||",
                        "link|https://h/\u00ff|js||",
                        "link|a" + han.repeat(5) + "|js||source map",
                        "long 0"));
    }

    @Test
    void scriptsAreReadByOneCopyOfTheProgramForEachThreadThatReads() throws Exception {
        List<String> expected = calls(PAGE_SCRIPTS, true);
        ExecutorService threads = Executors.newFixedThreadPool(16);
        try {
            List<Callable<List<String>>> reads = new ArrayList<>();
            for (int i = 0; i < 200; i++) {
                reads.add(() -> calls(PAGE_SCRIPTS, true));
            }
            for (Future<List<String>> read : threads.invokeAll(reads)) {
                assertThat(read.get(), is(equalTo(expected)));
            }
        } finally {
            threads.shutdownNow();
        }
        assertThat(JsExtractor.copies() <= JsExtractor.MAX_READERS, is(true));
    }

    /**
     * The copies a test asks for: as many as can wait, and one more than the failures allowed. A
     * method, not a field: the bridge loads this class with the Java reader, which has no copies.
     */
    private static int waiting() {
        return Math.min(JsExtractor.MAX_READERS, JsExtractor.MAX_FAILURES + 1);
    }

    /**
     * Reads on {@code n} threads until {@code n} copies run, then lets them all wait. A copy starts
     * only when every other is busy, so no more than {@code n} start.
     */
    private static void startCopies(int n) throws Exception {
        String script = "x".repeat(1 << 20) + ";fetch('/a')";
        AtomicBoolean done = new AtomicBoolean();
        ExecutorService threads = Executors.newFixedThreadPool(n);
        List<Future<Object>> reads = new ArrayList<>();
        try {
            for (int i = 0; i < n; i++) {
                reads.add(
                        threads.submit(
                                () -> {
                                    while (!done.get()) {
                                        assertThat(
                                                calls(List.of(script), true),
                                                contains("link|/a|js||", "long 0"));
                                    }
                                    return null;
                                }));
            }
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(60);
            while (JsExtractor.copies() < n) {
                assertThat(System.nanoTime() < deadline, is(true));
                Thread.sleep(2);
            }
        } finally {
            done.set(true);
            threads.shutdown();
            assertThat(threads.awaitTermination(60, TimeUnit.SECONDS), is(true));
        }
        for (Future<Object> read : reads) {
            read.get();
        }
        assertThat(JsExtractor.copies(), is(n));
    }

    /**
     * Ends the copies of the fixture in {@code dir} this JVM started and waits until they have:
     * Windows keeps a running program from being deleted with its folder.
     */
    private static void endCopiesIn(Path dir) throws Exception {
        for (ProcessHandle copy : ProcessHandle.current().descendants().toList()) {
            if (copy.info().command().orElse("").startsWith(dir.toString())) {
                copy.destroyForcibly();
                copy.onExit().get(30, TimeUnit.SECONDS);
            }
        }
    }

    private static void withReader(Runnable test) {
        withProgram(System.getProperty(JsExtractor.PROPERTY), test);
    }

    private interface Check {
        void run() throws Exception;
    }

    private static Runnable checked(Check check) {
        return () -> {
            try {
                check.run();
            } catch (RuntimeException | Error e) {
                throw e;
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        };
    }

    @Test
    void copiesThatEndedWhileTheyWaitedArePassedOverAndNoneCountsAsAFailure() {
        withReader(
                checked(
                        () -> {
                            startCopies(waiting());
                            List<ProcessHandle> waiting = JsExtractor.processes();
                            assertThat(waiting.size(), is(waiting()));
                            // Killed, as the system may kill them, or as a sleep may end them.
                            for (ProcessHandle copy : waiting) {
                                copy.destroyForcibly();
                                copy.onExit().get();
                            }
                            // More pages than the failures that turn the reader off: each is read.
                            for (int i = 0; i <= JsExtractor.MAX_FAILURES; i++) {
                                assertThat(
                                        calls(List.of("fetch('/b')"), true),
                                        contains("link|/b|js||", "long 0"));
                            }
                            // The ended copies were let go, and one new copy read the pages.
                            assertThat(JsExtractor.copies(), is(1));
                        }));
    }

    /** A copy of the fixture under {@code name}, which picks how it reads scripts. */
    private static String fixtureNamed(Path dir, String name) throws IOException {
        Path fixture = Path.of(System.getProperty("wirezap.test.jsCallsFixture"));
        String file = fixture.getFileName().toString();
        Path copy = dir.resolve(file.endsWith(".exe") ? name + ".exe" : name);
        Files.copy(fixture, copy);
        assertThat(copy.toFile().setExecutable(true), is(true));
        return copy.toString();
    }

    @Test
    void aCopyThatEndsDuringARequestIsReplacedOnce(@TempDir Path dir) throws Exception {
        // Each copy answers its first request with no finding, and ends halfway through its
        // answer to the next: after a link to /partial for the first script.
        List<String> page = List.of("fetch('/a')", "fetch('/b')");
        try {
            withProgram(
                    fixtureNamed(dir, "reader-once"),
                    () -> {
                        assertThat(calls(page, true), contains("long 0"));
                        // The waiting copy ends during this request: a new copy reads the page,
                        // and what the ended copy gave before it ended is not kept.
                        assertThat(calls(page, true), contains("long 0"));
                        assertThat(calls(page, true), contains("long 0"));
                        assertThat(JsExtractor.copies(), is(1));
                    });
        } finally {
            endCopiesIn(dir);
        }
    }

    @Test
    void withoutTheProgramEachPageSaysWhyItsScriptsWereNotRead() {
        withProgram(
                "no-such-program",
                () ->
                        assertThat(
                                calls(List.of("fetch('/a')"), true),
                                contains(
                                        "gap|error|http://site.test/app.js|scripts not read:"
                                                + " wirezap-js-calls, the reader of scripts,"
                                                + " is not installed",
                                        "long 0")));
        // Empty scripts need no program.
        withProgram(
                "no-such-program",
                () -> assertThat(calls(List.of("", ""), true), contains("long 0")));
    }

    @Test
    void aProgramThatIsNotTheReaderFailsAndRestsAfterThreeFailures() {
        String java = ProcessHandle.current().info().command().orElseThrow();
        withProgram(
                java,
                () -> {
                    for (int i = 1; i < JsExtractor.MAX_FAILURES; i++) {
                        String gap = calls(List.of("fetch('/a')"), true).get(0);
                        assertThat(gap, gap.startsWith("gap|error|"), is(true));
                        assertThat(gap, gap.contains("the reader of scripts failed ("), is(true));
                    }
                    String last = calls(List.of("fetch('/a')"), true).get(0);
                    assertThat(
                            last,
                            last.contains("failed 3 times in a row and rests for 60 s (last: "),
                            is(true));
                    // Resting: no copy is started for the next page.
                    assertThat(calls(List.of("fetch('/b')"), true).get(0), is(equalTo(last)));
                    // None of the copies that failed is kept.
                    assertThat(JsExtractor.copies(), is(0));
                });
    }

    /** Runs {@code test} with the first rest and the time between looks cut to {@code millis}. */
    private static void withShortRests(long millis, Runnable test) {
        long pause = JsExtractor.pauseMillis;
        long look = JsExtractor.lookAgainMillis;
        JsExtractor.pauseMillis = millis;
        JsExtractor.lookAgainMillis = millis;
        try {
            test.run();
        } finally {
            JsExtractor.pauseMillis = pause;
            JsExtractor.lookAgainMillis = look;
        }
    }

    private static void sleep(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    @Test
    void aReaderThatKeepsFailingRestsLongerEachTimeAndIsTriedAgainAfterEachRest() {
        String java = ProcessHandle.current().info().command().orElseThrow();
        withShortRests(
                500,
                () ->
                        withProgram(
                                java,
                                () -> {
                                    for (int i = 1; i < JsExtractor.MAX_FAILURES; i++) {
                                        calls(List.of("fetch('/a')"), true);
                                    }
                                    long rest = 500;
                                    for (int failures = JsExtractor.MAX_FAILURES;
                                            failures < JsExtractor.MAX_FAILURES + 3;
                                            failures++) {
                                        String gap = calls(List.of("fetch('/a')"), true).get(0);
                                        assertThat(
                                                gap,
                                                gap.contains(
                                                        "failed "
                                                                + failures
                                                                + " times in a row and rests for "
                                                                + (rest < 1000
                                                                        ? rest + " ms"
                                                                        : rest / 1000 + " s")),
                                                is(true));
                                        // While it rests, a page is not given to the program.
                                        assertThat(
                                                calls(List.of("fetch('/a')"), true).get(0),
                                                is(equalTo(gap)));
                                        sleep(rest + 100);
                                        rest *= 2;
                                    }
                                }));
        // The rest doubles with each failure, up to its longest.
        assertThat(JsExtractor.rest(1), is(JsExtractor.PAUSE_MILLIS));
        assertThat(JsExtractor.rest(JsExtractor.MAX_FAILURES), is(JsExtractor.PAUSE_MILLIS));
        assertThat(
                JsExtractor.rest(JsExtractor.MAX_FAILURES + 2), is(4 * JsExtractor.PAUSE_MILLIS));
        assertThat(
                JsExtractor.rest(JsExtractor.MAX_FAILURES + 4), is(JsExtractor.MAX_PAUSE_MILLIS));
        assertThat(JsExtractor.rest(Integer.MAX_VALUE), is(JsExtractor.MAX_PAUSE_MILLIS));
    }

    @Test
    void aReaderThatRestedReadsAgainOnceItWorks() {
        withShortRests(
                500,
                () ->
                        withReader(
                                () -> {
                                    long before = JsExtractor.timeoutMillis;
                                    try {
                                        JsExtractor.timeoutMillis = 1;
                                        for (int i = 0; i < JsExtractor.MAX_FAILURES; i++) {
                                            calls(List.of(SLOW_SCRIPT), true);
                                        }
                                    } finally {
                                        JsExtractor.timeoutMillis = before;
                                    }
                                    String gap = calls(List.of("fetch('/a')"), true).get(0);
                                    assertThat(gap, gap.contains("rests for 500 ms"), is(true));
                                    sleep(600);
                                    assertThat(
                                            calls(List.of("fetch('/a')"), true),
                                            contains("link|/a|js||", "long 0"));
                                    // A page read starts the count again: one failure is one.
                                    JsExtractor.timeoutMillis = 1;
                                    try {
                                        String failed = calls(List.of(SLOW_SCRIPT), true).get(0);
                                        assertThat(
                                                failed,
                                                failed.contains("the reader of scripts failed (no"),
                                                is(true));
                                    } finally {
                                        JsExtractor.timeoutMillis = before;
                                    }
                                }));
    }

    @Test
    void aProgramInstalledWhileWireZapRunsIsFoundWithoutARestart(@TempDir Path dir)
            throws Exception {
        Path reader = Path.of(System.getProperty(JsExtractor.PROPERTY));
        Path later = dir.resolve(reader.getFileName());
        try {
            withShortRests(
                    500,
                    () ->
                            withProgram(
                                    later.toString(),
                                    checked(
                                            () -> {
                                                String gap =
                                                        calls(List.of("fetch('/a')"), true).get(0);
                                                assertThat(
                                                        gap,
                                                        gap.endsWith("is not installed"),
                                                        is(true));
                                                Files.copy(reader, later);
                                                assertThat(
                                                        later.toFile().setExecutable(true),
                                                        is(true));
                                                // Looked for again once the time is up.
                                                assertThat(
                                                        calls(List.of("fetch('/a')"), true).get(0),
                                                        is(equalTo(gap)));
                                                sleep(600);
                                                assertThat(
                                                        calls(List.of("fetch('/a')"), true),
                                                        contains("link|/a|js||", "long 0"));
                                            })));
        } finally {
            endCopiesIn(dir);
        }
    }

    @Test
    void aReaderThatDoesNotAnswerIsKilledAtItsTimeLimit() {
        String deaf = System.getProperty("wirezap.test.jsCallsFixture");
        long before = JsExtractor.timeoutMillis;
        JsExtractor.timeoutMillis = 300;
        try {
            withProgram(
                    deaf,
                    () -> {
                        long start = System.nanoTime();
                        String gap = calls(List.of("fetch('/a')"), true).get(0);
                        long millis = (System.nanoTime() - start) / 1_000_000;
                        assertThat(gap, gap.contains("no answer within 300 ms"), is(true));
                        assertThat(millis < 5_000, is(true));
                        assertThat(JsExtractor.copies(), is(0));
                    });
        } finally {
            JsExtractor.timeoutMillis = before;
        }
    }

    /** A script of 40,000 calls: too much to read in a millisecond, and under 1 MiB to send. */
    private static final String SLOW_SCRIPT = "fetch('/a');".repeat(40_000);

    @Test
    void aReaderThatRestsStopsTheCopiesThatWait() {
        withReader(
                checked(
                        () -> {
                            startCopies(waiting());
                            long before = JsExtractor.timeoutMillis;
                            JsExtractor.timeoutMillis = 1;
                            try {
                                // Each failure ends the waiting copy it was given.
                                List<String> last = List.of();
                                for (int i = 0; i < JsExtractor.MAX_FAILURES; i++) {
                                    last = calls(List.of(SLOW_SCRIPT), true);
                                    assertThat(
                                            last.get(0),
                                            last.get(0).contains("no answer within 1 ms"),
                                            is(true));
                                }
                                assertThat(
                                        last.get(0),
                                        last.get(0).contains("failed 3 times in a row and rests"),
                                        is(true));
                            } finally {
                                JsExtractor.timeoutMillis = before;
                            }
                            // Resting: the copies still waiting are stopped too.
                            assertThat(JsExtractor.copies(), is(0));
                        }));
    }

    @Test
    void failuresRestTheReaderOnlyInARow() {
        withReader(
                () -> {
                    long before = JsExtractor.timeoutMillis;
                    try {
                        for (int round = 0; round < 3; round++) {
                            // Two failures, then a page read: the count starts again.
                            JsExtractor.timeoutMillis = 1;
                            for (int i = 1; i < JsExtractor.MAX_FAILURES; i++) {
                                String gap = calls(List.of(SLOW_SCRIPT), true).get(0);
                                assertThat(gap, gap.contains("no answer within 1 ms"), is(true));
                                assertThat(gap, gap.contains("rests"), is(false));
                            }
                            JsExtractor.timeoutMillis = before;
                            assertThat(
                                    calls(List.of("fetch('/a')"), true),
                                    contains("link|/a|js||", "long 0"));
                        }
                    } finally {
                        JsExtractor.timeoutMillis = before;
                    }
                });
    }

    @Test
    void theInstallationOfTheReaderCanBeToldBeforeACrawl() {
        assertThat(JsExtractor.installed(), is(true));
        assertThat(Crawler.readsScripts(), is(true));
        withProgram(
                "no-such-program",
                () -> {
                    assertThat(JsExtractor.installed(), is(false));
                    assertThat(Crawler.readsScripts(), is(false));
                });
    }

    @Test
    void answersOfAnySizeAreReadWhole() {
        // More addresses than two bytes count, and an address of 2,000 characters.
        StringBuilder script = new StringBuilder();
        for (int i = 0; i < 70_000; i++) {
            script.append("fetch('/p").append(i).append("');");
        }
        String longest = "/" + "q".repeat(1999);
        script.append("fetch('").append(longest).append("');");
        List<String> calls = calls(List.of(script.toString()), true);
        assertThat(calls.size(), is(70_002));
        assertThat(calls.get(0), is("link|/p0|js||"));
        assertThat(calls.get(69_999), is("link|/p69999|js||"));
        assertThat(calls.get(70_000), is("link|" + longest + "|js||"));
        assertThat(calls.get(70_001), is("long 0"));
    }

    @Test
    void aLargerRequestHasASecondMoreForEachMibSent() {
        withReader(
                () -> {
                    assertThat(
                            calls(List.of("fetch('/a')"), true),
                            contains("link|/a|js||", "long 0"));
                    long before = JsExtractor.timeoutMillis;
                    JsExtractor.timeoutMillis = 1;
                    try {
                        // 2 MiB sent: 1 ms and two more seconds, enough to read it.
                        String large = "x".repeat(1 << 20) + ";fetch('/large')";
                        assertThat(
                                calls(List.of(large), true),
                                contains("link|/large|js||", "long 0"));
                        // Under 1 MiB sent: 1 ms alone, too little for 40,000 calls.
                        String gap = calls(List.of(SLOW_SCRIPT), true).get(0);
                        assertThat(gap, gap.contains("no answer within 1 ms"), is(true));
                    } finally {
                        JsExtractor.timeoutMillis = before;
                    }
                });
    }

    @Test
    void resettingStopsEveryCopyAndForgetsTheFailures(@TempDir Path dir) throws Exception {
        long before = JsExtractor.timeoutMillis;
        ExecutorService reader = Executors.newSingleThreadExecutor();
        try {
            withProgram(
                    fixtureNamed(dir, "reader-stuck"),
                    checked(
                            () -> {
                                // A copy busy with a script for longer than the test runs.
                                JsExtractor.timeoutMillis = 60_000;
                                Future<List<String>> busy =
                                        reader.submit(() -> calls(List.of("fetch('/a')"), true));
                                long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
                                while (JsExtractor.copies() == 0) {
                                    assertThat(System.nanoTime() < deadline, is(true));
                                    Thread.sleep(2);
                                }
                                JsExtractor.reset();
                                // Stopped: its request fails now, not at its time limit.
                                String gap = busy.get(30, TimeUnit.SECONDS).get(0);
                                assertThat(gap, gap.startsWith("gap|error|"), is(true));
                                assertThat(JsExtractor.copies(), is(0));
                                // Two failures, a reset, and one more: the reader stays on.
                                JsExtractor.reset();
                                JsExtractor.timeoutMillis = 200;
                                for (int i = 0; i < JsExtractor.MAX_FAILURES; i++) {
                                    if (i == JsExtractor.MAX_FAILURES - 1) {
                                        JsExtractor.reset();
                                    }
                                    String failed = calls(List.of("fetch('/a')"), true).get(0);
                                    assertThat(
                                            failed,
                                            failed.contains("no answer within 200 ms"),
                                            is(true));
                                    assertThat(failed, failed.contains("rests"), is(false));
                                }
                            }));
        } finally {
            JsExtractor.timeoutMillis = before;
            reader.shutdownNow();
            endCopiesIn(dir);
        }
    }

    @Test
    void copiesStillRunningWhenZapExitsAreStopped(@TempDir Path dir) throws Exception {
        // In this JVM: a copy started, so the stop is registered for when the JVM exits.
        withReader(
                () -> {
                    assertThat(
                            Runtime.getRuntime().removeShutdownHook(JsExtractor.STOP_AT_EXIT),
                            is(false));
                    assertThat(
                            calls(List.of("fetch('/a')"), true),
                            contains("link|/a|js||", "long 0"));
                    assertThat(
                            Runtime.getRuntime().removeShutdownHook(JsExtractor.STOP_AT_EXIT),
                            is(true));
                    Runtime.getRuntime().addShutdownHook(JsExtractor.STOP_AT_EXIT);
                });
        // In a JVM that exits while its copy is busy with a script and reads no more input.
        Path args = dir.resolve("java.args");
        Files.writeString(
                args,
                "-cp \""
                        + System.getProperty("java.class.path").replace('\\', '/')
                        + "\"\n-D"
                        + JsExtractor.PROPERTY
                        + "=\""
                        + fixtureNamed(dir, "reader-stuck").replace('\\', '/')
                        + "\"\n",
                StandardCharsets.UTF_8);
        Process jvm =
                new ProcessBuilder(
                                ProcessHandle.current().info().command().orElseThrow(),
                                "@" + args,
                                CrawlPartsUnitTest.class.getName())
                        .redirectError(ProcessBuilder.Redirect.DISCARD)
                        .start();
        ProcessHandle copy = null;
        try {
            var in = new DataInputStream(jvm.getInputStream());
            OutputStream out = jvm.getOutputStream();
            out.write(4);
            out.flush();
            assertThat(readInt(in), is(1));
            out.write(2);
            out.flush();
            // Its processes: the copy, and on Windows the console host of the JVM.
            List<ProcessHandle> copies = new ArrayList<>();
            for (int i = readInt(in); i > 0; i--) {
                ProcessHandle.of(readInt(in))
                        .filter(p -> p.info().command().orElse("").contains("reader-stuck"))
                        .ifPresent(copies::add);
            }
            assertThat(copies.size(), is(1));
            copy = copies.get(0);
            out.write(0);
            out.flush();
            assertThat(jvm.waitFor(30, TimeUnit.SECONDS), is(true));
            // Unstopped, the copy would run for a minute more.
            copy.onExit().get(10, TimeUnit.SECONDS);
            assertThat(copy.isAlive(), is(false));
        } finally {
            List<ProcessHandle> left = new ArrayList<>(jvm.descendants().toList());
            if (copy != null) {
                left.add(copy);
            }
            jvm.destroyForcibly();
            for (ProcessHandle p : left) {
                p.destroyForcibly();
                p.onExit().get(30, TimeUnit.SECONDS);
            }
        }
    }

    @Test
    void theProgramIsToldThisJvmsCharacterClasses() {
        // \b of Java 18 and older takes every letter as part of a word; later ones ASCII alone.
        boolean asciiWord = Runtime.version().feature() >= 19;
        assertThat(JsExtractor.Tables.unicodeWord(), is(!asciiWord));
        // The upper-case table holds the BMP alone: no other code point upper-cases to A-Z.
        for (int cp = Character.MIN_SUPPLEMENTARY_CODE_POINT;
                cp <= Character.MAX_CODE_POINT;
                cp++) {
            String up = new String(Character.toChars(cp)).toUpperCase(Locale.ROOT);
            assertThat(up, JsExtractor.Tables.isUpperAscii(up), is(false));
        }
        assertThat(JsExtractor.Tables.isUpperAscii("A"), is(true));
        assertThat(JsExtractor.Tables.isUpperAscii("PATCH"), is(true));
        assertThat(JsExtractor.Tables.isUpperAscii("Z".repeat(255)), is(true));
        for (String no : List.of("", "@", "[", "a", "z", "POSt", "Z".repeat(256))) {
            assertThat(no, JsExtractor.Tables.isUpperAscii(no), is(false));
        }
        assertThat(
                calls(
                        List.of("fetch('/p', {method: 'patch'}); fetch('/z', {method: 'ZAP'})"),
                        true),
                contains("note|/p|PATCH|js|api call not made (PATCH)", "link|/z|js||", "long 0"));
        // Spellings of a method that only Java's upper case reads as one: "po\u017ft" is POST.
        assertThat(
                calls(List.of("fetch('/a', {method: 'po\u017ft'})"), true),
                contains("note|/a|POST|js|api call not made (POST)", "long 0"));
    }

    private static void withProgram(String program, Runnable test) {
        String before = System.getProperty(JsExtractor.PROPERTY);
        System.setProperty(JsExtractor.PROPERTY, program);
        JsExtractor.reset();
        try {
            test.run();
        } finally {
            if (before == null) {
                System.clearProperty(JsExtractor.PROPERTY);
            } else {
                System.setProperty(JsExtractor.PROPERTY, before);
            }
            JsExtractor.reset();
        }
    }

    /**
     * The bridge of {@code rust/js-extract-check}, which compares this reader of scripts with the
     * Java reader it replaced. Each request on standard input is a byte 1, a byte that is 1 to read
     * the scripts in one call, a count and the scripts; the answer is the nanoseconds the reading
     * took, the bytes this thread allocated, the long literals and every call made to the sink,
     * each as a count and its texts. A byte 2 asks for the processes this JVM started, a byte 3 for
     * its version, a byte 4 starts reading a script on a thread that does not keep the JVM running
     * and answers the copies kept once one is, and a byte 0 ends. Numbers are little-endian; texts
     * are a length and UTF-16 units.
     */
    public static void main(String[] args) throws IOException {
        var in = new DataInputStream(new BufferedInputStream(System.in, 1 << 16));
        var out = new BufferedOutputStream(new FileOutputStream(FileDescriptor.out), 1 << 16);
        // Anything printed on standard output would end up in the answers.
        System.setOut(System.err);
        var threads = (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();
        for (int op = in.read(); op > 0; op = in.read()) {
            if (op == 2) {
                List<ProcessHandle> children = ProcessHandle.current().children().toList();
                writeInt(out, children.size());
                for (ProcessHandle child : children) {
                    writeInt(out, (int) child.pid());
                }
                out.flush();
                continue;
            }
            if (op == 3) {
                writeText(out, Runtime.version().toString());
                out.flush();
                continue;
            }
            if (op == 4) {
                Thread reading =
                        new Thread(
                                () ->
                                        JsExtractor.extract(
                                                SCRIPT_BASE,
                                                "fetch('/a')",
                                                recording(new ArrayList<>())),
                                "reading");
                reading.setDaemon(true);
                reading.start();
                long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
                while (JsExtractor.copies() == 0 && System.nanoTime() < deadline) {
                    try {
                        Thread.sleep(2);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
                writeInt(out, JsExtractor.copies());
                out.flush();
                continue;
            }
            boolean batch = in.read() == 1;
            int count = readInt(in);
            List<String> scripts = new ArrayList<>(count);
            for (int i = 0; i < count; i++) {
                scripts.add(readText(in));
            }
            List<String> calls = new ArrayList<>();
            DiscoverySource.Sink sink = recording(calls);
            long allocated = threads.getCurrentThreadAllocatedBytes();
            long start = System.nanoTime();
            int longLiterals = 0;
            if (batch) {
                longLiterals = JsExtractor.extract(SCRIPT_BASE, scripts, sink);
            } else {
                for (String s : scripts) {
                    longLiterals += JsExtractor.extract(SCRIPT_BASE, s, sink);
                }
            }
            long nanos = System.nanoTime() - start;
            allocated = threads.getCurrentThreadAllocatedBytes() - allocated;
            writeLong(out, nanos);
            writeLong(out, allocated);
            writeInt(out, longLiterals);
            writeInt(out, calls.size());
            for (String call : calls) {
                writeText(out, call);
            }
            out.flush();
        }
        out.flush();
    }

    private static int readInt(DataInputStream in) throws IOException {
        return Integer.reverseBytes(in.readInt());
    }

    private static String readText(DataInputStream in) throws IOException {
        int n = readInt(in);
        char[] text = new char[n];
        for (int i = 0; i < n; i++) {
            text[i] = Character.reverseBytes(in.readChar());
        }
        return new String(text);
    }

    private static void writeInt(OutputStream out, int v) throws IOException {
        out.write(v);
        out.write(v >>> 8);
        out.write(v >>> 16);
        out.write(v >>> 24);
    }

    private static void writeLong(OutputStream out, long v) throws IOException {
        writeInt(out, (int) v);
        writeInt(out, (int) (v >>> 32));
    }

    private static void writeText(OutputStream out, String s) throws IOException {
        writeInt(out, s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            out.write(c);
            out.write(c >>> 8);
        }
    }
}
