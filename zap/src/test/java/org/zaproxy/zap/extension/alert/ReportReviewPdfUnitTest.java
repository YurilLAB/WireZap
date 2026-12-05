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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.cos.COSName;
import org.apache.pdfbox.text.PDFTextStripper;
import org.junit.jupiter.api.Test;

class ReportReviewPdfUnitTest {

    @Test
    void shouldEmitOnlyReviewedTextInAnInertDocument() throws IOException {
        String visible = "Résumé Ωμέγα Москва €7.50\n[REDACTED]\nLiteral () <> /JavaScript";
        byte[] pdf = ReportReviewPdf.render(visible);
        assertArrayEquals(pdf, ReportReviewPdf.render(visible));
        try (var document = Loader.loadPDF(pdf)) {
            assertEquals(1, document.getNumberOfPages());
            var stripper = new PDFTextStripper();
            stripper.setLineSeparator("\n");
            assertEquals(visible, stripper.getText(document).stripTrailing());
            assertNull(document.getDocument().getTrailer().getItem(COSName.INFO));
            var catalog = document.getDocumentCatalog();
            assertNull(catalog.getMetadata());
            assertNull(catalog.getNames());
            assertNull(catalog.getAcroForm());
            assertNull(catalog.getOpenAction());
            assertNull(catalog.getCOSObject().getItem(COSName.AA));
            var page = document.getPage(0);
            assertTrue(page.getAnnotations().isEmpty());
            var font =
                    page.getResources()
                            .getFont(page.getResources().getFontNames().iterator().next());
            assertTrue(font.isEmbedded());
            assertFalse(document.isEncrypted());
        }
    }

    @Test
    void shouldPublishIdenticalBytesForEquivalentLayouts() throws IOException {
        assertArrayEquals(
                ReportReviewPdf.render("section\treport\n"),
                ReportReviewPdf.render("section report"));
        assertArrayEquals(ReportReviewPdf.render(""), ReportReviewPdf.render("\n \t \n"));
        assertArrayEquals(
                ReportReviewPdf.render("report"), ReportReviewPdf.render("report  \n \t\n"));
    }

    @Test
    void shouldPaginateWrapAndPreserveEveryNonSpaceCharacter() throws IOException {
        String tokens = "   " + "i".repeat(200) + "WWWW  \t" + "Mixed words (abc) ".repeat(35);
        String input =
                IntStream.range(0, 130)
                        .mapToObj(i -> i + ": " + tokens)
                        .collect(Collectors.joining("\n"));
        try (var document = Loader.loadPDF(ReportReviewPdf.render(input))) {
            assertTrue(document.getNumberOfPages() > 3);
            assertEquals(
                    input.replaceAll("\\s", ""),
                    new PDFTextStripper().getText(document).replaceAll("\\s", ""));
        }
    }

    @Test
    void shouldPreserveEmptyPageAndRefuseExcessiveInputOrPagination() throws IOException {
        try (var document = Loader.loadPDF(ReportReviewPdf.render(""))) {
            assertEquals(1, document.getNumberOfPages());
            assertTrue(new PDFTextStripper().getText(document).isBlank());
            assertFalse(document.getPage(0).hasContents());
        }
        for (String input :
                List.of("z".repeat(1_048_577), "Ω".repeat(524_289), "\n".repeat(26_000))) {
            assertThrows(
                    ReportReviewPdf.UnsupportedTextException.class,
                    () -> ReportReviewPdf.render(input));
        }
    }

    @Test
    void shouldRejectInvisibleControlsAndInvalidTextEvenAfterComplexScript() {
        for (String input : List.of("עברית\u202eABC", "A\u0000B", "\u200B", "\u202e", "\uD800")) {
            assertThrows(
                    ReportReviewPdf.UnsupportedTextException.class,
                    () -> ReportReviewPdf.render(input));
        }
    }
}
