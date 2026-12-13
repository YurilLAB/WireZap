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
package org.zaproxy.zap.extension.alert;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.withSettings;

import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.util.Locale;
import org.apache.commons.httpclient.URI;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.text.PDFTextStripper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.model.HistoryReference;
import org.zaproxy.zap.utils.I18N;

class FindingsReportUnitTest {

    private static final LocalDate DAY = LocalDate.of(2026, 12, 13);
    private I18N previous;
    private int ids;

    @BeforeEach
    void setUp() {
        previous = Constant.messages;
        Constant.messages = new I18N(Locale.ENGLISH);
    }

    @AfterEach
    void tearDown() {
        Constant.messages = previous;
    }

    private Alert alert(String name, int risk, int confidence, String method, String uri) {
        return alert(40018, name, risk, confidence, method, uri);
    }

    private Alert alert(
            int rule, String name, int risk, int confidence, String method, String uri) {
        var alert = new Alert(rule, risk, confidence, name);
        alert.setAlertId(++ids);
        alert.setUri(uri);
        alert.setNodeName(uri);
        HistoryReference reference = mock(HistoryReference.class, withSettings().stubOnly());
        given(reference.getMethod()).willReturn(method);
        try {
            given(reference.getURI()).willReturn(new URI(uri, true));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        alert.setHistoryRef(reference);
        return alert;
    }

    private AlertTreeModel tree(Alert... alerts) {
        var model = new AlertTreeModel(mock(ExtensionAlert.class));
        for (Alert alert : alerts) {
            model.addPath(alert);
        }
        return model;
    }

    private AlertTreeModel shop() {
        var injections = new Alert[3];
        for (int i = 0; i < 3; i++) {
            injections[i] =
                    alert(
                            "SQL Injection",
                            Alert.RISK_HIGH,
                            Alert.CONFIDENCE_MEDIUM,
                            "GET",
                            "https://shop.example/search?q=" + i);
            injections[i].setParam("q");
            injections[i].setDescription("SQL injection may be possible.");
            injections[i].setSolution("Use prepared statements.");
            injections[i].setReference("https://owasp.org/sqli\nhttps://owasp.org/sqli");
            injections[i].setCweId(89);
            injections[i].setEvidence("syntax error near 'x'");
        }
        var cookie =
                alert(
                        "Cookie No HttpOnly Flag",
                        Alert.RISK_LOW,
                        Alert.CONFIDENCE_MEDIUM,
                        "GET",
                        "https://shop.example/");
        cookie.setParam("session");
        var version1 =
                alert(
                        "Server Leaks Version",
                        Alert.RISK_INFO,
                        Alert.CONFIDENCE_HIGH,
                        "GET",
                        "https://shop.example/a");
        var version2 =
                alert(
                        "Server Leaks Version",
                        Alert.RISK_INFO,
                        Alert.CONFIDENCE_HIGH,
                        "GET",
                        "https://shop.example/b");
        var dismissed =
                alert(
                        "Possible Path Traversal",
                        Alert.RISK_HIGH,
                        Alert.CONFIDENCE_FALSE_POSITIVE,
                        "GET",
                        "https://shop.example/go");
        return tree(
                cookie, version1, injections[0], dismissed, injections[1], version2, injections[2]);
    }

    @Test
    void aReportListsWhatWasFoundMostSeriousFirstWithWhereAndHowToFixIt() {
        String text = FindingsReport.from(shop()).text(DAY);

        assertTrue(text.startsWith("# Security findings for shop.example\n\n"), text);
        assertTrue(
                text.contains("Found by WireZap on December 13, 2026. 2 issues need attention."));
        assertTrue(text.contains("- High risk: 1 issue in 3 places\n"), text);
        assertTrue(text.contains("- Medium risk: 0 issues in 0 places\n"), text);
        assertTrue(text.contains("- Low risk: 1 issue in 1 place\n"), text);
        assertTrue(text.contains("- Informational: 1 note\n"), text);
        assertTrue(
                text.contains("## Fix these first\n\n1. SQL Injection: High risk, 3 places\n"),
                text);
        int injection = text.indexOf("### High risk: SQL Injection\n");
        int cookie = text.indexOf("### Low risk: Cookie No HttpOnly Flag\n");
        assertTrue(injection > 0 && cookie > injection, text);
        assertTrue(text.contains("Medium confidence. Found in 3 places.\n"), text);
        assertTrue(text.contains("#### What it is\nSQL injection may be possible.\n"), text);
        assertTrue(text.contains("#### How to fix it\nUse prepared statements.\n"), text);
        assertTrue(text.contains("- GET https://shop.example/search?q=0 (parameter q)\n"), text);
        assertTrue(text.contains("#### Evidence\n    syntax error near 'x'\n"), text);
        assertTrue(
                text.contains(
                        "- CWE-89: https://cwe.mitre.org/data/definitions/89.html\n"
                                + "- https://owasp.org/sqli\n\n"),
                text);
        assertTrue(text.contains("## Informational notes\n"), text);
        assertTrue(text.contains("- Server Leaks Version: 2 places\n"), text);
        assertTrue(
                text.contains("## Left out of this report\n\n- 1 alert marked as a false positive"),
                text);
        assertFalse(text.contains("Possible Path Traversal"), text);
        assertEquals(text, FindingsReport.from(shop()).text(DAY));
    }

    @Test
    void manyPlacesAreCountedLongEvidenceIsCutAndControlsAreRemoved() {
        var alerts = new Alert[15];
        for (int i = 0; i < alerts.length; i++) {
            alerts[i] =
                    alert(
                            "Cross Site Scripting (Reflected)",
                            Alert.RISK_HIGH,
                            Alert.CONFIDENCE_HIGH,
                            "POST",
                            "https://a.example/form" + i);
            alerts[i].setEvidence("<script>\u0000alert(1)</script>" + "x".repeat(400));
            alerts[i].setDescription("First line.\r\n\r\n\r\n\tSecond\u0007 line.  ");
        }
        String text = FindingsReport.from(tree(alerts)).text(DAY);

        assertTrue(text.contains("- POST https://a.example/form0\n"), text);
        assertTrue(text.contains("- and 5 more places\n"), text);
        assertTrue(text.contains("#### What it is\nFirst line.\n\nSecond line.\n"), text);
        int evidence = text.indexOf("#### Evidence\n    ") + "#### Evidence\n    ".length();
        String shown = text.substring(evidence, text.indexOf('\n', evidence));
        assertTrue(shown.startsWith("<script> alert(1)</script>xxx"), shown);
        assertTrue(shown.endsWith(" \u2026") || shown.endsWith("x \u2026"), shown);
        assertTrue(shown.length() <= FindingsReport.MAX_EVIDENCE + 2, shown);
        assertTrue(
                text.codePoints()
                        .noneMatch(p -> p != '\n' && ReportReviewPdf.invalidDisplayCodePoint(p)),
                text);
    }

    @Test
    void findingsWithTheSameNameAndRiskFromDifferentRulesAreJoined() {
        var first =
                alert(
                        40018,
                        "SQL Injection",
                        Alert.RISK_HIGH,
                        Alert.CONFIDENCE_LOW,
                        "GET",
                        "https://x.example/a");
        var second =
                alert(
                        40019,
                        "SQL Injection",
                        Alert.RISK_HIGH,
                        Alert.CONFIDENCE_HIGH,
                        "GET",
                        "https://x.example/b");
        second.setSolution("Use prepared statements.");
        var tree = tree(first, second);
        assertEquals(2, tree.getRoot().getChildCount());

        String text = FindingsReport.from(tree).text(DAY);
        assertEquals(1, text.split("### High risk: SQL Injection\n", -1).length - 1, text);
        assertTrue(text.contains("- High risk: 1 issue in 2 places\n"), text);
        assertTrue(text.contains("High confidence. Found in 2 places.\n"), text);
        assertTrue(text.contains("#### How to fix it\nUse prepared statements.\n"), text);
        assertTrue(text.contains("- GET https://x.example/a\n- GET https://x.example/b\n"), text);
    }

    @Test
    void anEmptyTreeSaysWhatToDo() {
        String text = FindingsReport.from(tree()).text(DAY);
        assertTrue(text.startsWith("# Security findings\n"), text);
        assertTrue(text.contains("Nothing that needs fixing was found."), text);
        assertTrue(text.contains("The Alerts tab has no findings yet."), text);
        assertFalse(text.contains("## Findings"), text);
    }

    @Test
    void aVeryLargeTreeStaysWithinTheReviewLimitAndSaysWhatWasLeftOut() {
        var alerts = new Alert[400];
        for (int i = 0; i < alerts.length; i++) {
            alerts[i] =
                    alert(
                            "Finding " + i,
                            Alert.RISK_MEDIUM,
                            Alert.CONFIDENCE_MEDIUM,
                            "GET",
                            "https://site" + (i % 3) + ".example/" + i);
            alerts[i].setDescription("Long text. ".repeat(400));
            alerts[i].setSolution("Fix it. ".repeat(400));
        }
        String text = FindingsReport.from(tree(alerts)).text(DAY);
        assertTrue(text.startsWith("# Security findings for 3 sites\n"), text.substring(0, 80));
        assertTrue(
                text.getBytes(StandardCharsets.UTF_8).length <= ReportReviewFiles.MAX_TEXT_BYTES);
        assertTrue(text.contains("more findings did not fit in this report"), "no cut note");
        assertTrue(text.contains("\nand 390 more, listed below\n"), "no first-ten note");
    }

    @Test
    void theReportBecomesAStyledPdfWithItsMarksTurnedIntoLayout() throws Exception {
        String text = FindingsReport.from(shop()).text(DAY);
        var rendered = ReportReviewPdf.renderWithLayout(text);
        assertFalse(rendered.imageOnly());
        try (var document = Loader.loadPDF(rendered.bytes())) {
            String pdf = new PDFTextStripper().getText(document);
            assertTrue(pdf.contains("Security findings for shop.example"), pdf);
            assertTrue(pdf.contains("High risk"), pdf);
            assertTrue(pdf.contains("SQL Injection"), pdf);
            assertFalse(pdf.contains("### "), pdf);
            assertFalse(pdf.contains("#### "), pdf);
        }
    }
}
