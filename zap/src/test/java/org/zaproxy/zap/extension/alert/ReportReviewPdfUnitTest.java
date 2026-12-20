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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeMap;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.cos.COSName;
import org.apache.pdfbox.text.PDFTextStripper;
import org.apache.pdfbox.text.TextPosition;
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

    private static final String STYLED =
            "# Security findings for shop.example\n\nFound by WireZap.\n\n## At a glance\n\n"
                    + "- High risk: 1 issue in 3 places\n\n## Findings\n\n"
                    + "### High risk: SQL Injection\n\nMedium confidence.\n\n"
                    + "#### Evidence\n    token [REDACTED] here\n";

    @Test
    void shouldLayOutAMarkedReportWithEveryCharacterButItsMarks() throws IOException {
        var rendered = ReportReviewPdf.renderWithLayout(STYLED);
        assertFalse(rendered.imageOnly());
        byte[] pdf = rendered.bytes();
        assertArrayEquals(pdf, ReportReviewPdf.render(STYLED));
        try (var document = Loader.loadPDF(pdf)) {
            assertEquals(1, document.getNumberOfPages());
            String text = new PDFTextStripper().getText(document);
            // The marks go; a risk level becomes a tag before the finding's name.
            String expected =
                    STYLED.replace("### High risk: ", "High risk ")
                            .replaceAll("(?m)^(#{1,4} |- |    )", "");
            assertEquals(expected.replaceAll("\\s", ""), text.replaceAll("\\s", ""));
            assertTrue(text.contains("[REDACTED]"));
            assertNull(document.getDocument().getTrailer().getItem(COSName.INFO));
            var catalog = document.getDocumentCatalog();
            assertNull(catalog.getMetadata());
            assertNull(catalog.getNames());
            assertNull(catalog.getAcroForm());
            assertNull(catalog.getOpenAction());
            var page = document.getPage(0);
            assertTrue(page.getAnnotations().isEmpty());
            for (var name : page.getResources().getFontNames()) {
                assertTrue(page.getResources().getFont(name).isEmbedded());
            }
        }
    }

    @Test
    void shouldPaginateAMarkedReportAndKeepEveryCharacterButItsMarks() throws IOException {
        var report = new StringBuilder("# Findings\n\n");
        for (int i = 0; i < 120; i++) {
            report.append("### Low risk: Finding ")
                    .append(i)
                    .append("\n\n#### What it is\n")
                    .append("Words that wrap across the page. ".repeat(12))
                    .append("\n- GET https://example.org/")
                    .append("p".repeat(160))
                    .append("\n\n");
        }
        String visible = report.toString();
        try (var document = Loader.loadPDF(ReportReviewPdf.render(visible))) {
            assertTrue(document.getNumberOfPages() > 10);
            String expected =
                    visible.replace("### Low risk: ", "Low risk ")
                            .replaceAll("(?m)^(#{1,4} |- |    )", "");
            assertEquals(
                    expected.replaceAll("\\s", ""),
                    new PDFTextStripper().getText(document).replaceAll("\\s", ""));
        }
    }

    @Test
    void shouldKeepThePlainLayoutForTextWithoutATitleMark() throws IOException {
        String plain = STYLED.substring(2);
        try (var document = Loader.loadPDF(ReportReviewPdf.render(plain))) {
            var stripper = new PDFTextStripper();
            stripper.setLineSeparator("\n");
            assertTrue(stripper.getText(document).contains("### High risk: SQL Injection"));
        }
        assertTrue(
                ReportReviewPdf.renderWithLayout("# Report\n\u05e2\u05d1\u05e8\u05d9\u05ea")
                        .imageOnly());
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

    /** The glyphs of a PDF by baseline, top to bottom. */
    private static final class Glyphs extends PDFTextStripper {
        final TreeMap<Integer, List<TextPosition>> lines = new TreeMap<>();

        Glyphs() throws IOException {}

        @Override
        protected void processTextPosition(TextPosition text) {
            lines.computeIfAbsent(Math.round(text.getYDirAdj()), k -> new ArrayList<>()).add(text);
        }

        /** The baseline of the line holding {@code word}. */
        int lineOf(String word) {
            return lines.entrySet().stream()
                    .filter(e -> text(e.getValue()).contains(word))
                    .findFirst()
                    .orElseThrow()
                    .getKey();
        }

        /** The x where {@code word} starts on its line. */
        float xOf(String word) {
            var line = sorted(lines.get(lineOf(word)));
            return line.get(text(line).indexOf(word)).getXDirAdj();
        }

        /** The x of the first glyph of the next row, a row's height below the given line. */
        float nextRowStart(int baseline) {
            var next = lines.higherEntry(baseline + 8).getValue();
            return sorted(next).get(0).getXDirAdj();
        }

        private static List<TextPosition> sorted(List<TextPosition> line) {
            var copy = new ArrayList<>(line);
            copy.sort((a, b) -> Float.compare(a.getXDirAdj(), b.getXDirAdj()));
            return copy;
        }

        private static String text(List<TextPosition> line) {
            return sorted(line).stream()
                    .map(TextPosition::getUnicode)
                    .collect(Collectors.joining());
        }
    }

    @Test
    void wrappedRowsOfAFindingHeadingAndOfANumberedItemStartUnderTheirText() throws Exception {
        String words =
                "Lorem ipsum dolor sit amet, consectetur adipiscing elit, ".repeat(4).strip();
        String text =
                "# Findings\n\n1. First "
                        + words
                        + "\n\n### High risk: Second "
                        + words
                        + "\n\nBody.\n";
        var glyphs = new Glyphs();
        try (var document = Loader.loadPDF(ReportReviewPdf.render(text))) {
            glyphs.getText(document);
        }
        // The number stands at the margin, before the item's text; the text's later rows line up
        // with its first word.
        float item = glyphs.xOf("First");
        assertTrue(glyphs.xOf("1.") < item - 5, "the number before the text");
        assertEquals(item, glyphs.nextRowStart(glyphs.lineOf("First")), 0.5f);
        // A heading's later rows start where its text does, after the risk tag.
        float heading = glyphs.xOf("Second");
        assertEquals(heading, glyphs.nextRowStart(glyphs.lineOf("Second")), 0.5f);
    }
}
