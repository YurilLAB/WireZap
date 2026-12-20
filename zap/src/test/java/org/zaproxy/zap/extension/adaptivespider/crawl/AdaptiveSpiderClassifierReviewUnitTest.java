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
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.startsWith;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * The classifier, the change allowlist and the redactor (review of 19 December 2026): what the cart
 * exemption may not hide, words spelled in mixed case, anti-CSRF names, one-time values as the
 * server reads them, secrets in reasons and in recorded requests, and input that used to end a
 * crawl with a stack overflow.
 */
class AdaptiveSpiderClassifierReviewUnitTest extends CrawlTestBase {

    private static final RiskClassifier ANY = new RiskClassifier();
    private static final RiskClassifier READ_ONLY = new RiskClassifier(ActionPolicy.DEFAULT);

    private static FormModel.Field field(String type, String name, String value) {
        return new FormModel.Field("input", type, name, value, false, false, Map.of(), List.of());
    }

    private static FormModel form(String action, String label, FormModel.Field... fields) {
        return form(action, "", label, fields);
    }

    private static FormModel form(
            String action, String submitName, String label, FormModel.Field... fields) {
        return new FormModel(
                "post",
                action,
                null,
                "",
                "",
                List.of(fields),
                List.of(
                        new FormModel.Submit(
                                submitName, submitName.isEmpty() ? "" : "1", label, "")));
    }

    private static RiskClassifier.Verdict classify(FormModel form) {
        return ANY.classifyForm(form, url(HOST + form.getAction()), form.getSubmits().get(0));
    }

    private static RiskClass link(String path) {
        return ANY.classifyLink("GET", url(HOST + path), "", "").riskClass();
    }

    private static RiskClass link(String path, String text) {
        return ANY.classifyLink("GET", url(HOST + path), text, "").riskClass();
    }

    private static RiskClass parsed(String html) {
        FormModel form = HtmlPage.parse(html).getForms().get(0).form();
        return ANY.classifyForm(
                        form,
                        url(HOST + form.getAction()),
                        form.getSubmits().isEmpty() ? null : form.getSubmits().get(0))
                .riskClass();
    }

    @Test
    void aFormThatTakesATextAndTheWritersAddressIsAChange() {
        // "Add" beside an e-mail field was read as a form that changes the account's address:
        // the comment form, the one that stores what a visitor writes, was never sent.
        assertThat(
                parsed(
                        "<form method=post action=/posts/7/comments><input name=author>"
                                + "<input type=email name=email>"
                                + "<textarea name=comment></textarea>"
                                + "<button>Add comment</button></form>"),
                is(RiskClass.CHANGE));
        assertThat(
                parsed(
                        "<form method=post action=/products/3/reviews><input name=name>"
                                + "<input name=email><select name=rating><option>5</select>"
                                + "<textarea name=review></textarea>"
                                + "<input type=submit value=\"Add review\"></form>"),
                is(RiskClass.CHANGE));
        // A contact form whose hidden field names what it makes.
        assertThat(
                parsed(
                        "<form method=post action=/contact>"
                                + "<input type=hidden name=form_id value=new_message>"
                                + "<input name=name><input name=email>"
                                + "<textarea name=message></textarea>"
                                + "<input type=submit value=Send></form>"),
                is(RiskClass.CHANGE));
    }

    @Test
    void aFormForTheAccountsOwnAddressIsStillNeverSent() {
        // No text beside the address.
        assertThat(
                parsed(
                        "<form method=post action=/account><input type=email name=email>"
                                + "<button>Update</button></form>"),
                is(RiskClass.CHANGE_CREDENTIALS));
        // The form speaks of e-mail itself: in its address, or on its button.
        assertThat(
                parsed(
                        "<form method=post action=/account/email><input type=email name=email>"
                                + "<textarea name=reason></textarea>"
                                + "<button>Change</button></form>"),
                is(RiskClass.CHANGE_CREDENTIALS));
        assertThat(
                parsed(
                        "<form method=post action=/profile><input name=email>"
                                + "<textarea name=bio></textarea>"
                                + "<button>Update email</button></form>"),
                is(RiskClass.CHANGE_CREDENTIALS));
        // It shows the address the account has.
        assertThat(
                parsed(
                        "<form method=post action=/profile>"
                                + "<input type=email name=email value=\"ada@site.test\">"
                                + "<textarea name=bio></textarea>"
                                + "<button>Update profile</button></form>"),
                is(RiskClass.CHANGE_CREDENTIALS));
        // A password beside it.
        assertThat(
                parsed(
                        "<form method=post action=/profile><input name=email>"
                                + "<input type=password name=current_password>"
                                + "<textarea name=bio></textarea>"
                                + "<button>Update</button></form>"),
                is(RiskClass.CHANGE_CREDENTIALS));
    }

    @Test
    void aCartFormThatPaysIsAPayment() {
        // A remove checkbox next to "Pay now": the cart exemption is for removing a line only.
        assertThat(
                classify(
                                form(
                                        "/cart/checkout",
                                        "pay",
                                        "Pay now",
                                        field("checkbox", "remove_item[3]", "1"),
                                        field("text", "qty[3]", "1")))
                        .riskClass(),
                is(RiskClass.PAYMENT));
        assertThat(
                classify(
                                form(
                                        "/basket",
                                        "place_order",
                                        "Place order",
                                        field("hidden", "delete_voucher", ""),
                                        field("text", "qty[3]", "1")))
                        .riskClass(),
                is(RiskClass.PAYMENT));
        assertThat(link("/cart/pay?remove_coupon=1", "Pay now"), is(RiskClass.PAYMENT));
    }

    @Test
    void whereARequestReturnsToDoesNotMakeItACartChange() {
        // Rails signs out with a DELETE; the page it returns to is the cart.
        assertThat(
                classify(
                                form(
                                        "/users/sign_out",
                                        "Sign out",
                                        field("hidden", "_method", "delete"),
                                        field("hidden", "return_to", "/cart")))
                        .riskClass(),
                is(RiskClass.END_SESSION));
        assertThat(
                classify(
                                form(
                                        "/account",
                                        "Delete my account",
                                        field("hidden", "_method", "delete"),
                                        field("hidden", "return_to", "/cart")))
                        .riskClass(),
                is(RiskClass.DESTRUCTIVE));
        assertThat(
                classify(
                                form(
                                        "/account/delete",
                                        "Delete my account",
                                        field("hidden", "redirect", "/basket")))
                        .riskClass(),
                is(RiskClass.DESTRUCTIVE));
        assertThat(
                link("/account/delete?return=cart", "Delete my account"),
                is(RiskClass.DESTRUCTIVE));
        assertThat(link("/profile/remove?next=%2Fcart"), is(RiskClass.DESTRUCTIVE));
    }

    @Test
    void removingALineOfTheCartIsStillAChange() {
        assertThat(link("/cart/?remove_item=5f2c&_wpnonce=1b2c3d4e5f"), is(RiskClass.CHANGE));
        assertThat(link("/checkout/cart/delete/id/12/"), is(RiskClass.CHANGE));
        assertThat(
                link("/index.php?main_page=shopping_cart&action=remove_product&product_id=3"),
                is(RiskClass.CHANGE));
        // Sylius: a DELETE of a cart item. Shopware: the cart is named only by "line item" and
        // by the page the form returns to.
        assertThat(
                classify(
                                form(
                                        "/en_US/cart/item/57",
                                        "Remove",
                                        field("hidden", "_method", "DELETE")))
                        .riskClass(),
                is(RiskClass.CHANGE));
        assertThat(
                classify(
                                form(
                                        "/checkout/line-item/delete/0190a1b2",
                                        "Remove",
                                        field(
                                                "hidden",
                                                "redirectTo",
                                                "frontend.checkout.cart.page")))
                        .riskClass(),
                is(RiskClass.CHANGE));
    }

    @Test
    void aWordSpelledInMixedCaseIsStillTheWord() {
        // IIS, ASP.NET and many routers match without regard to case: /LoGoUt.php signs out.
        for (String path :
                List.of("/LoGoUt.php", "/Account/LOgOff", "/logOUT.php", "/user/SignOUT")) {
            assertThat(path, link(path), is(RiskClass.END_SESSION));
        }
        for (String path :
                List.of(
                        "/newsletter/unSubscribe?id=5",
                        "/user/DeLeTe/5",
                        "/admin.php?action=shutDown",
                        "/admin.php?action=rollBack",
                        "/admin.php?do=reStart")) {
            assertThat(path, link(path), is(RiskClass.DESTRUCTIVE));
        }
        assertThat(
                classify(form("/Account/LogOff", "Continue", field("hidden", "id", "5")))
                        .riskClass(),
                is(RiskClass.END_SESSION));
        assertThat(
                classify(form("/api/Items/DeLeTe", "OK", field("hidden", "id", "5"))).riskClass(),
                is(RiskClass.DESTRUCTIVE));
        // Whole words only: a camelCase name that merely holds the letters is read as before.
        for (String path :
                List.of("/api/getUserProfile", "/blog/PostList", "/docs/signOutPolicyGuide")) {
            assertThat(path, RiskClassifier.joinedWords(path).isEmpty(), is(false));
        }
        assertThat(link("/api/getUserProfile"), is(RiskClass.READ));
        assertThat(link("/blog/PostList?page=2"), is(RiskClass.READ));
    }

    @Test
    void anAntiCsrfTokenUnderAnyOfItsNamesMakesAVerbAnAction() {
        for (String token : List.of("__elgg_token", "_token", "_csrf_token", "token")) {
            String path =
                    "/action/admin/plugins/deactivate?plugin_guids[]=7&" + token + "=abc123def456";
            assertThat(path, link(path, "Deactivate"), is(RiskClass.DESTRUCTIVE));
        }
        assertThat(link("/action/admin/plugins/deactivate?plugin_guids[]=7"), is(RiskClass.READ));
    }

    @Test
    void aOneTimeValueIsJudgedAsTheServerReadsIt() {
        // A base64 token's padding arrives percent-encoded.
        for (String query :
                List.of(
                        "id=5&token=dGVzdDEyMzQ1Ng%3D%3D",
                        "id=5&token=dGVzdDEyMzQ1Ng==", "id=5&token=1700000000-AbCdEf%2Bxyz")) {
            RiskClassifier.Verdict v =
                    READ_ONLY.classifyLink("GET", url(HOST + "/buglist.cgi?" + query), "", "");
            assertThat(query, v.allowed(), is(false));
            assertThat(query, v.reason(), containsString("one-time token"));
        }
        assertThat(
                READ_ONLY
                        .classifyLink("GET", url(HOST + "/buglist.cgi?id=5&token=open"), "", "")
                        .allowed(),
                is(true));
    }

    @Test
    void aReasonDoesNotRepeatASecret() {
        RiskClassifier.Verdict path =
                READ_ONLY.classifyLink(
                        "GET",
                        url(HOST + "/admin/pages/task:copy/admin-nonce:3d9f0b2a7c1e"),
                        "",
                        "");
        assertThat(path.allowed(), is(false));
        assertThat(path.reason(), not(containsString("3d9f0b2a7c1e")));
        assertThat(path.reason(), containsString("admin-nonce:" + Redactor.MASK));

        RiskClassifier.Verdict named =
                ANY.classifyLink(
                        "GET",
                        url(HOST + "/api?revoke_token=9f3a7c21d4e8b6aa&_wpnonce=1b2c3d4e5f"),
                        "",
                        "");
        assertThat(named.riskClass(), is(RiskClass.DESTRUCTIVE));
        assertThat(named.reason(), not(containsString("9f3a7c21d4e8b6aa")));

        // Whatever builds a reason, the crawl's records mask what it quotes.
        Evidence evidence = new Evidence();
        evidence.gap("refused", "anon", HOST + "/a", "not sent: api_key=k-1234567 (safe method)");
        assertThat(
                evidence.getGaps().get(0).reason(),
                is("not sent: api_key=" + Redactor.MASK + " (safe method)"));
        evidence.skip(
                new Evidence.SkippedAction(
                        "anon",
                        HOST + "/b",
                        "GET",
                        "DESTRUCTIVE",
                        "action: path /x/token:9f3a7c21 with password=hunter2",
                        HOST + "/"));
        String reason = evidence.getSkippedActions().get(0).reason();
        assertThat(reason, not(containsString("9f3a7c21")));
        assertThat(reason, not(containsString("hunter2")));
        assertThat(Redactor.text(reason), is(reason));
    }

    @Test
    void aLongStringDoesNotOverflowTheStack() {
        // Each of these ended the crawl with a StackOverflowError.
        String longText = "a\\\"b ".repeat(40_000);
        String json = "{\"note\":\"" + longText + "\",\"password\":\"hunter2\"}";
        assertThat(
                Redactor.body("application/json", json),
                is("{\"note\":\"" + longText + "\",\"password\":\"" + Redactor.MASK + "\"}"));

        StringBuilder part =
                new StringBuilder("--b\r\nContent-Disposition: form-data; name=\"password\"\r\n");
        for (int i = 0; i < 20_000; i++) {
            part.append("X-Header-").append(i).append(": v\r\n");
        }
        String masked =
                Redactor.body("multipart/form-data; boundary=b", part + "\r\nhunter2\r\n--b--\r\n");
        assertThat(masked, not(containsString("hunter2")));

        ActionPolicy policy =
                ActionPolicy.of(
                        ActionPolicy.Mode.READ_AND_CHANGE,
                        List.of("http://site\\.test/(?:[a-z0-9]|/)*"));
        String refusal =
                policy.refusal(RiskClass.CHANGE, url(HOST + "/" + "ab/".repeat(2600) + "x!"));
        assertThat(refusal, startsWith("change allowlist pattern too slow"));
        assertThat(policy.refusal(RiskClass.CHANGE, url(HOST + "/ab/cd")), is((String) null));
    }

    @Test
    void wordsOfALongRunOfAccentsAreReadInLinearTime() {
        String marks = "e" + "\u0301\u0300".repeat(100_000) + " delete";
        List<String> words =
                assertTimeoutPreemptively(Duration.ofSeconds(2), () -> RiskClassifier.words(marks));
        assertThat(words, is(List.of("e", "delete")));
        assertThat(RiskClassifier.words("Cerrar sesi\u00f3n"), is(List.of("cerrar", "sesion")));
        assertThat(RiskClassifier.words("Se de\u0301connecter"), is(List.of("se", "deconnecter")));
    }

    @Test
    void theRedactorMasksWhatASecretNameHoldsWhateverItsShape() {
        // An array or an object under a secret name, a name written with an escape.
        assertThat(
                Redactor.body(
                        "application/json",
                        "{\"password\":[\"hunter2\",\"x\"],\"\\u0070assword\":\"s1\","
                                + "\"auth\":{\"value\":\"s2\",\"n\":[1,{\"k\":\"s3\"}]},"
                                + "\"user\":{\"name\":\"al\",\"api_key\":\"k1\"},"
                                + "\"secret\":true,\"pin\":null,\"token\":\"\",\"otp\": 123456 }"),
                is(
                        "{\"password\":\"[redacted]\",\"\\u0070assword\":\"[redacted]\","
                                + "\"auth\":\"[redacted]\","
                                + "\"user\":{\"name\":\"al\",\"api_key\":\"[redacted]\"},"
                                + "\"secret\":true,\"pin\":null,\"token\":\"\",\"otp\": \"[redacted]\" }"));
        // A script that names no type sends its JSON as text/plain.
        assertThat(
                Redactor.body("text/plain;charset=UTF-8", "{\"password\":\"hunter2\"}"),
                is("{\"password\":\"[redacted]\"}"));
        assertThat(
                Redactor.body("", "user=al&password=hunter2"), is("user=al&password=[redacted]"));
        assertThat(
                Redactor.body("text/plain", "user=al\r\npassword=hunter2\r\n"),
                is("user=al\r\npassword=[redacted]\r\n"));
        assertThat(
                Redactor.body(
                        "text/xml",
                        "<login xmlns:a=\"urn:a\"><user>al</user><a:password>hunter2</a:password>"
                                + "<session token=\"abc123\"/></login>"),
                is(
                        "<login xmlns:a=\"urn:a\"><user>al</user><a:password>[redacted]</a:password>"
                                + "<session token=\"[redacted]\"/></login>"));
        // A numbered name is the same name.
        for (String name : List.of("pass1", "pwd2", "password_2", "token3")) {
            assertThat(name, Redactor.isSecretName(name), is(true));
        }
        for (String name : List.of("page2", "address1", "step3")) {
            assertThat(name, Redactor.isSecretName(name), is(false));
        }
    }

    @Test
    void theRedactorReadsAMultipartValueToItsBoundary() {
        String type = "multipart/form-data; boundary=b";
        // A value with a line that starts with two hyphens ends at the boundary, not there.
        assertThat(
                Redactor.body(
                        type,
                        "--b\r\nContent-Disposition: form-data; name=\"secret\"\r\n\r\n"
                                + "line1\r\n--line2-still-secret\r\n--b\r\n"
                                + "Content-Disposition: form-data; name=\"note\"\r\n\r\nhello\r\n--b--\r\n"),
                is(
                        "--b\r\nContent-Disposition: form-data; name=\"secret\"\r\n\r\n"
                                + "[redacted]\r\n--b\r\n"
                                + "Content-Disposition: form-data; name=\"note\"\r\n\r\nhello\r\n--b--\r\n"));
        // A name without quotes; a part with a type; a body cut short.
        assertThat(
                Redactor.body(
                        type,
                        "--b\r\nContent-Disposition: form-data; name=password\r\n"
                                + "Content-Type: text/plain\r\n\r\nhunter2\r\n--b--\r\n"),
                is(
                        "--b\r\nContent-Disposition: form-data; name=password\r\n"
                                + "Content-Type: text/plain\r\n\r\n[redacted]\r\n--b--\r\n"));
        assertThat(
                Redactor.body(
                        type,
                        "--b\r\nContent-Disposition: form-data; name=\"token\"\r\n\r\nabc123"),
                is("--b\r\nContent-Disposition: form-data; name=\"token\"\r\n\r\n[redacted]"));
        assertThat(
                Redactor.body(
                        type,
                        "--b\r\nContent-Disposition: form-data; name=\"token\"\r\n\r\n\r\n--b--\r\n"),
                is("--b\r\nContent-Disposition: form-data; name=\"token\"\r\n\r\n\r\n--b--\r\n"));
    }

    @Test
    void theRedactorMasksTheSecretsOfAUrlAParameterCarries() {
        assertThat(
                Redactor.url(HOST + "/p?next=/reset?token=abc123def&x=1"),
                is(HOST + "/p?next=/reset?token=[redacted]&x=1"));
        // Masked until a pass changes nothing: read again, the carried URL's escaped "&a=b" is part
        // of the token's value, so it is masked with it.
        assertThat(
                Redactor.url(HOST + "/p?next=%2Freset%3Ftoken%3Dabc123def%26a%3Db&x=1"),
                is(HOST + "/p?next=/reset?token=[redacted]&x=1"));
        assertThat(
                Redactor.url(HOST + "/p?next=/reset?token=[redacted]&x=1"),
                is(HOST + "/p?next=/reset?token=[redacted]&x=1"));
        // A value that carries no secret is kept as it was written.
        assertThat(
                Redactor.url(HOST + "/p?next=%2Fitems%3Fpage%3D2&filter=a=b"),
                is(HOST + "/p?next=%2Fitems%3Fpage%3D2&filter=a=b"));
        // The fragment of an implicit OAuth answer.
        assertThat(
                Redactor.url(HOST + "/cb#state=x&access_token=abc123def"),
                is(HOST + "/cb#state=x&access_token=[redacted]"));
    }
}
