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

import java.awt.Font;
import java.awt.Rectangle;
import java.awt.font.FontRenderContext;
import java.awt.font.TextLayout;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.util.List;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.cos.COSName;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.graphics.image.PDImageXObject;
import org.apache.pdfbox.text.PDFTextStripper;
import org.junit.jupiter.api.Test;

class ReportVisualPdfUnitTest {
    private static final Font FONT = new Font(Font.SANS_SERIF, Font.PLAIN, 22);
    private static final FontRenderContext CONTEXT = new FontRenderContext(null, true, true);

    @Test
    void shouldContainOnlyGrayscaleImagesOfTheReviewedText() throws IOException {
        try (var document = Loader.loadPDF(ReportVisualPdf.render("Reviewed [REDACTED]"))) {
            assertEquals(1, document.getNumberOfPages());
            assertTrue(new PDFTextStripper().getText(document).isBlank());
            assertNull(document.getDocument().getTrailer().getItem(COSName.INFO));
            assertNull(document.getDocumentCatalog().getMetadata());
            assertNull(document.getDocumentCatalog().getNames());
            assertNull(document.getDocumentCatalog().getOpenAction());
            var page = document.getPage(0);
            assertTrue(page.getAnnotations().isEmpty());
            assertFalse(page.getResources().getFontNames().iterator().hasNext());
            var ink = inkBounds(image(page), 0, 200);
            assertTrue(ink.x >= 95 && ink.x < 102 && ink.height > 10);
        }
    }

    @Test
    void shouldPlaceMixedRightToLeftTextAtTheRightMarginWhenTheFontSupportsIt() throws IOException {
        String text = "שלום 123 ABC";
        if (FONT.canDisplayUpTo(text) >= 0) {
            assertThrows(
                    ReportReviewPdf.UnsupportedTextException.class,
                    () -> ReportVisualPdf.render(text));
            return;
        }
        try (var document = Loader.loadPDF(ReportVisualPdf.render(text))) {
            var page = image(document.getPage(0));
            var bounds = inkBounds(page, 0, page.getHeight());
            var shaped = new TextLayout(text, FONT, CONTEXT);
            assertFalse(shaped.isLeftToRight());
            assertEquals(shaped.getBounds().getWidth(), bounds.width, 3.0);
            assertTrue(bounds.getMaxX() <= page.getWidth() - 95);
            assertTrue(bounds.getMaxX() >= page.getWidth() - 102);
        }
    }

    @Test
    void shouldKeepAnIndicConjunctIntactAtTheEndOfAWrappedLine() throws IOException {
        String cluster = "क्ष";
        if (FONT.canDisplayUpTo(cluster) >= 0
                || cluster.codePoints()
                        .anyMatch(
                                point ->
                                        new TextLayout(Character.toString(point), FONT, CONTEXT)
                                                .getBounds()
                                                .isEmpty())) {
            assertThrows(
                    ReportReviewPdf.UnsupportedTextException.class,
                    () -> ReportVisualPdf.render(cluster));
            return;
        }
        String prefix = "W".repeat((int) (995 / new TextLayout("W", FONT, CONTEXT).getAdvance()));
        // Leave less room than a conjunct. Compare wrapped ink with a reference on its own line.
        while (new TextLayout(prefix + cluster, FONT, CONTEXT).getAdvance() <= 995) {
            prefix += "i";
        }
        try (var wrapped = Loader.loadPDF(ReportVisualPdf.render(prefix + cluster));
                var expected = Loader.loadPDF(ReportVisualPdf.render(cluster))) {
            var first = image(wrapped.getPage(0));
            var reference = image(expected.getPage(0));
            var referenceInk = inkBounds(reference, 0, 160);
            int bottom = (int) inkBounds(first, 0, 220).getMaxY();
            assertTrue(bottom - referenceInk.getMaxY() > 12);
            var wrappedInk = inkBounds(first, bottom - referenceInk.height, bottom);
            assertEquals(referenceInk.width, wrappedInk.width);
            assertEquals(referenceInk.height, wrappedInk.height);
            for (int y = 0; y < referenceInk.height; y++) {
                for (int x = 0; x < referenceInk.width; x++) {
                    assertEquals(
                            reference.getRGB(referenceInk.x + x, referenceInk.y + y),
                            first.getRGB(wrappedInk.x + x, wrappedInk.y + y));
                }
            }
        }
    }

    @Test
    void shouldPublishIdenticalBytesForTheSamePixelsAndPaginate() throws IOException {
        assertArrayEquals(ReportVisualPdf.render("A\tB\n"), ReportVisualPdf.render("A       B"));
        String source = "Reviewed\n".repeat(60);
        byte[] pdf = ReportVisualPdf.render(source);
        assertArrayEquals(pdf, ReportVisualPdf.render(source));
        try (var document = Loader.loadPDF(pdf)) {
            assertTrue(document.getNumberOfPages() >= 2);
            for (var page : document.getPages()) {
                assertFalse(inkBounds(image(page), 0, 1684).isEmpty());
            }
        }
    }

    @Test
    void shouldRejectUnavailableGlyphsHiddenFormattingAndExcessiveLayoutWork() {
        for (String value :
                List.of(
                        "A\u202eB",
                        "\uD800",
                        "A\u0000B",
                        "\u200D",
                        "\u0378",
                        "a\ufe0f",
                        "a\u034f",
                        "\uE001",
                        "x".repeat(4097),
                        "\n".repeat(1200),
                        "a" + "\u0301".repeat(17),
                        "x".repeat(32769))) {
            assertThrows(
                    ReportReviewPdf.UnsupportedTextException.class,
                    () -> ReportVisualPdf.render(value));
        }
        String emoji = "😊";
        if (FONT.canDisplayUpTo(emoji) >= 0
                || new TextLayout(emoji, FONT, CONTEXT).getBounds().isEmpty()) {
            assertThrows(
                    ReportReviewPdf.UnsupportedTextException.class,
                    () -> ReportVisualPdf.render("A" + emoji));
        }
    }

    private static BufferedImage image(PDPage page) throws IOException {
        var resources = page.getResources();
        var names = resources.getXObjectNames().iterator();
        var image = (PDImageXObject) resources.getXObject(names.next());
        assertFalse(names.hasNext());
        assertEquals(1, image.getColorSpace().getNumberOfComponents());
        assertEquals(8, image.getBitsPerComponent());
        return image.getImage();
    }

    private static Rectangle inkBounds(BufferedImage image, int fromY, int toY) {
        var ink = new Rectangle();
        for (int y = fromY; y < toY; y++) {
            for (int x = 0; x < image.getWidth(); x++) {
                if ((image.getRGB(x, y) & 0xFF) < 180) {
                    var pixel = new Rectangle(x, y, 1, 1);
                    ink = ink.isEmpty() ? pixel : ink.union(pixel);
                }
            }
        }
        return ink;
    }
}
