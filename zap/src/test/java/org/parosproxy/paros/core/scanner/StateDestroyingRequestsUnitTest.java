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
package org.parosproxy.paros.core.scanner;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;

import org.apache.commons.configuration.ConversionException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.zaproxy.zap.extension.adaptivespider.crawl.RiskClass;
import org.zaproxy.zap.extension.adaptivespider.crawl.RiskClassifier;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/** Unit test for {@link StateDestroyingRequests}. */
class StateDestroyingRequestsUnitTest {

    private static final String FORM = "application/x-www-form-urlencoded";
    private static final String GUESTBOOK = "http://dvwa.test/vulnerabilities/xss_s/";

    @Test
    void shouldJudgeTheGuestbooksClearButtonAsDestructive() {
        // Given / When: the Traditional Spider submits DVWA's guestbook form once per button.
        RiskClassifier.Verdict verdict =
                StateDestroyingRequests.judge(
                        "POST",
                        GUESTBOOK,
                        FORM,
                        "txtName=ZAP&mtxMessage=&btnClear=Clear+Guestbook");
        // Then
        assertThat(verdict, is(notNullValue()));
        assertThat(verdict.riskClass(), is(equalTo(RiskClass.DESTRUCTIVE)));
    }

    @Test
    void shouldNotJudgeTheGuestbooksSignButton() {
        assertThat(
                StateDestroyingRequests.judge(
                        "POST", GUESTBOOK, FORM, "txtName=ZAP&mtxMessage=&btnSign=Sign+Guestbook"),
                is(nullValue()));
    }

    @Test
    void shouldJudgeAFormThatNamesItsActionInAField() {
        RiskClassifier.Verdict verdict =
                StateDestroyingRequests.judge(
                        "POST", "http://app.test/items", FORM, "id=7&action=delete");
        assertThat(verdict.riskClass(), is(equalTo(RiskClass.DESTRUCTIVE)));
    }

    @Test
    void shouldJudgeAFormPostedToADeletePath() {
        RiskClassifier.Verdict verdict =
                StateDestroyingRequests.judge(
                        "POST", "http://app.test/items/7/delete", FORM, "confirm=1");
        assertThat(verdict.riskClass(), is(equalTo(RiskClass.DESTRUCTIVE)));
    }

    @Test
    void shouldReadABodyWithoutAContentTypeAsAForm() {
        RiskClassifier.Verdict verdict =
                StateDestroyingRequests.judge(
                        "POST", GUESTBOOK, null, "txtName=ZAP&btnClear=Clear+Guestbook");
        assertThat(verdict.riskClass(), is(equalTo(RiskClass.DESTRUCTIVE)));
    }

    @Test
    void shouldNotTakeTypedTextForASubmitLabel() {
        // Given: a comment that talks about deleting, longer than a button's label.
        String body =
                "name=Ann&comment=Please+delete+the+old+posts+before+the+next+meeting&btnSign=Sign";
        // When / Then
        assertThat(StateDestroyingRequests.judge("POST", GUESTBOOK, FORM, body), is(nullValue()));
    }

    @Test
    void shouldNotJudgeAChangeToTheCartAsDestructive() {
        assertThat(
                StateDestroyingRequests.judge(
                        "POST", "http://shop.test/cart", FORM, "item=5&remove=Remove+from+cart"),
                is(nullValue()));
    }

    @Test
    void shouldJudgeTheBodyOfOtherContentTypesByTheUrlAlone() {
        // A JSON body is not read: the URL says nothing destructive.
        assertThat(
                StateDestroyingRequests.judge(
                        "POST", "http://app.test/api/items", "application/json", "{\"op\":\"x\"}"),
                is(nullValue()));
        // and a URL that does is judged as such.
        assertThat(
                StateDestroyingRequests.judge(
                                "POST",
                                "http://app.test/api/items/7/delete",
                                "application/json",
                                "{}")
                        .riskClass(),
                is(equalTo(RiskClass.DESTRUCTIVE)));
    }

    @Test
    void shouldJudgeABodyOfThousandsOfShortValuesInBoundedTime() {
        // A recorded bulk edit: thousands of short values, and the button that sent it.
        StringBuilder grid = new StringBuilder();
        for (int i = 0; i < 8000; i++) {
            grid.append("row").append(i).append("=on&");
        }
        // "Clear" names an action only as the button that sent the form.
        String delete = grid + "btnClear=Clear+Guestbook";
        String save = grid + "btnSave=Save+changes";
        org.junit.jupiter.api.Assertions.assertTimeoutPreemptively(
                java.time.Duration.ofSeconds(20),
                () -> {
                    assertThat(
                            StateDestroyingRequests.judge(
                                    "POST", "http://localhost/rows", FORM, delete),
                            is(notNullValue()));
                    assertThat(
                            StateDestroyingRequests.judge(
                                    "POST", "http://localhost/rows", FORM, save),
                            is(nullValue()));
                });
    }

    @Test
    void shouldCopeWithAMalformedBody() {
        assertThat(
                StateDestroyingRequests.judge("POST", GUESTBOOK, FORM, "a=%zz&&=&b"),
                is(nullValue()));
    }

    @Test
    void shouldJudgeTheDeleteMethodAsDestructive() {
        RiskClassifier.Verdict verdict =
                StateDestroyingRequests.judge("DELETE", "http://app.test/api/items/7", null, null);
        assertThat(verdict.riskClass(), is(equalTo(RiskClass.DESTRUCTIVE)));
    }

    @Test
    void shouldJudgeASignOutLink() {
        RiskClassifier.Verdict verdict =
                StateDestroyingRequests.judge("GET", "http://dvwa.test/logout.php", null, null);
        assertThat(verdict.riskClass(), is(equalTo(RiskClass.END_SESSION)));
    }

    @Test
    void shouldJudgeATrashLink() {
        RiskClassifier.Verdict verdict =
                StateDestroyingRequests.judge(
                        "GET",
                        "http://wp.test/wp-admin/post.php?post=5&action=trash&_wpnonce=1a2b3c4d5e",
                        null,
                        null);
        assertThat(verdict.riskClass(), is(equalTo(RiskClass.DESTRUCTIVE)));
    }

    @Test
    void shouldJudgeALinkWhosePathEndsInADestructiveVerb() {
        RiskClassifier.Verdict verdict =
                StateDestroyingRequests.judge("GET", "http://app.test/items/7/remove", null, null);
        assertThat(verdict.riskClass(), is(equalTo(RiskClass.DESTRUCTIVE)));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "http://dvwa.test/vulnerabilities/xss_r/?name=ZAP",
                "http://app.test/search?q=shoes",
                "http://app.test/items/7",
                "http://app.test/vulnerabilities/sqli/?id=1&Submit=Submit"
            })
    void shouldNotJudgeReads(String url) {
        assertThat(StateDestroyingRequests.judge("GET", url, null, null), is(nullValue()));
    }

    @Test
    void shouldScanASearchForAStrongWordLast() {
        // The classifier reads strong words such as "delete" anywhere in a URL: the search is
        // scanned after the rest, which loses nothing.
        assertThat(
                StateDestroyingRequests.judge("GET", "http://app.test/search?q=delete", null, null)
                        .riskClass(),
                is(equalTo(RiskClass.DESTRUCTIVE)));
    }

    @Test
    void shouldNotJudgeWhatCannotBeRead() {
        assertThat(StateDestroyingRequests.judge(null, GUESTBOOK, null, null), is(nullValue()));
        assertThat(StateDestroyingRequests.judge("GET", null, null, null), is(nullValue()));
        assertThat(StateDestroyingRequests.judge("GET", "not a url", null, null), is(nullValue()));
    }

    @Test
    void shouldTakeShortValuesForLabels() {
        assertThat(StateDestroyingRequests.looksLikeLabel("Clear Guestbook"), is(true));
        assertThat(StateDestroyingRequests.looksLikeLabel("one two three four"), is(true));
        assertThat(StateDestroyingRequests.looksLikeLabel("one two three four five"), is(false));
        assertThat(StateDestroyingRequests.looksLikeLabel("x".repeat(40)), is(true));
        assertThat(StateDestroyingRequests.looksLikeLabel("x".repeat(41)), is(false));
        assertThat(StateDestroyingRequests.looksLikeLabel(""), is(false));
        assertThat(StateDestroyingRequests.looksLikeLabel(null), is(false));
    }

    @Test
    void shouldCountOnlyTheClassesThatDestroyState() {
        for (RiskClass riskClass : RiskClass.values()) {
            boolean expected =
                    riskClass == RiskClass.DESTRUCTIVE
                            || riskClass == RiskClass.END_SESSION
                            || riskClass == RiskClass.CHANGE_CREDENTIALS;
            assertThat(
                    riskClass.name(),
                    StateDestroyingRequests.destroysState(riskClass),
                    is(equalTo(expected)));
        }
    }

    @Test
    void shouldBeOnByDefault() {
        assertThat(StateDestroyingRequests.isEnabled(null), is(true));
        assertThat(StateDestroyingRequests.isEnabled(new ZapXmlConfiguration()), is(true));
    }

    @Test
    void shouldBeTurnedOffByTheConfiguration() {
        ZapXmlConfiguration config = new ZapXmlConfiguration();
        config.setProperty(StateDestroyingRequests.ENABLED_KEY, "false");
        assertThat(StateDestroyingRequests.isEnabled(config), is(false));
    }

    @Test
    void shouldStayOnWithAValueThatIsNotABoolean() {
        ZapXmlConfiguration config = new ZapXmlConfiguration();
        config.setProperty(StateDestroyingRequests.ENABLED_KEY, "sometimes");
        assertThat(StateDestroyingRequests.isEnabled(config), is(true));
        // The configuration does throw for it, so the fallback is what keeps the scan going.
        org.junit.jupiter.api.Assertions.assertThrows(
                ConversionException.class,
                () -> config.getBoolean(StateDestroyingRequests.ENABLED_KEY, true));
    }
}
