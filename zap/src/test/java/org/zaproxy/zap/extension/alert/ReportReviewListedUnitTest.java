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
package org.zaproxy.zap.extension.alert;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Locale;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.extension.alert.ReportSensitiveText.Finding;
import org.zaproxy.zap.extension.alert.ReportSensitiveText.Kind;
import org.zaproxy.zap.utils.I18N;

class ReportReviewListedUnitTest {

    @Test
    void itemsAreListedInReadingOrderWithTheirLineAndAShortPreview() {
        String text = "one\ntoken=abc123\nmail bob@example.org\n" + "long ".repeat(20);
        int mail = text.indexOf("bob@");
        int token = text.indexOf("abc123");
        int long1 = text.indexOf("long");
        var listed =
                ReportReviewDialog.listedIn(
                        text,
                        List.of(
                                new Finding(long1, text.length(), Kind.SECRET),
                                new Finding(mail, mail + 15, Kind.EMAIL),
                                new Finding(token, token + 6, Kind.TOKEN)));
        assertEquals(3, listed.size());
        assertEquals(
                new ReportReviewDialog.Listed(token, token + 6, Kind.TOKEN, 2, "abc123"),
                listed.get(0));
        assertEquals(3, listed.get(1).line());
        assertEquals("bob@example.org", listed.get(1).preview());
        assertEquals(4, listed.get(2).line());
        String preview = listed.get(2).preview();
        assertTrue(
                preview.endsWith("\u2026") && preview.codePointCount(0, preview.length()) == 32,
                preview);
    }

    @Test
    void theListStopsAtItsLimit() {
        String text = "x".repeat(ReportReviewDialog.MAX_LISTED + 10);
        var findings = new java.util.ArrayList<Finding>();
        for (int i = 0; i < ReportReviewDialog.MAX_LISTED + 10; i++) {
            findings.add(new Finding(i, i + 1, Kind.SECRET));
        }
        assertEquals(
                ReportReviewDialog.MAX_LISTED, ReportReviewDialog.listedIn(text, findings).size());
    }

    @Test
    void theTitleSaysWhenTheListShowsOnlyTheFirstItems() {
        var previous = Constant.messages;
        Constant.messages = new I18N(Locale.ENGLISH);
        try {
            assertEquals("Likely sensitive text: 7", ReportReviewDialog.listedTitle(7, 7));
            assertEquals(
                    "Likely sensitive text: 900, the first 500 listed",
                    ReportReviewDialog.listedTitle(500, 900));
            assertEquals(
                    Constant.messages.getString("wirezap.reportreview.listednone"),
                    ReportReviewDialog.listedTitle(0, 0));
        } finally {
            Constant.messages = previous;
        }
    }

    @Test
    void theLongestLineDecidesWhetherTheReportWraps() {
        assertEquals(0, ReportReviewDialog.longestLine(""));
        assertEquals(3, ReportReviewDialog.longestLine("ab\ncde\n"));
        assertEquals(5, ReportReviewDialog.longestLine("a\nbcdef"));
        assertEquals(4, ReportReviewDialog.longestLine("\n\n\nabcd"));
    }
}
