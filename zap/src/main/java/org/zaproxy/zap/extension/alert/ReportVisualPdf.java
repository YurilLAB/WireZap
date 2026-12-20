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

import java.awt.Color;
import java.awt.Font;
import java.awt.RenderingHints;
import java.awt.font.FontRenderContext;
import java.awt.font.LineBreakMeasurer;
import java.awt.font.TextAttribute;
import java.awt.font.TextLayout;
import java.awt.image.BufferedImage;
import java.awt.image.DataBufferByte;
import java.io.IOException;
import java.security.MessageDigest;
import java.text.AttributedString;
import java.text.BreakIterator;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.graphics.image.LosslessFactory;

/** Render complex text using JVM shaping. Only the resulting grayscale pixels enter the PDF. */
final class ReportVisualPdf {
    // A4 at 144 dpi. Size and page bounds also limit uncompressed image and PDF stream memory.
    private static final int WIDTH = 1191;
    private static final int HEIGHT = 1684;
    private static final int MARGIN = 96;
    private static final int LINE_WIDTH = WIDTH - 2 * MARGIN;
    private static final int MAX_PAGES = 12;
    private static final int MAX_CHARS = 32768;
    private static final int MAX_PARAGRAPH = 4096;
    private static final int MAX_CLUSTER = 16;
    private static final Font FONT = new Font(Font.SANS_SERIF, Font.PLAIN, 22);
    private static final FontRenderContext CONTEXT = new FontRenderContext(null, true, true);

    private ReportVisualPdf() {}

    static byte[] render(String visible) throws IOException {
        if (visible.length() > MAX_CHARS) {
            throw new ReportReviewPdf.UnsupportedTextException();
        }
        var pages = new Layout();
        var checked = new HashSet<Integer>();
        int start = 0;
        while (start < visible.length()) {
            int end = visible.indexOf('\n', start);
            if (end < 0) {
                end = visible.length();
            }
            if (end - start > MAX_PARAGRAPH) {
                throw new ReportReviewPdf.UnsupportedTextException();
            }
            pages.paragraph(visible.substring(start, end), checked);
            start = end + 1;
        }
        MessageDigest digest = ReportReviewPdf.newDigest();
        try (var document = new PDDocument()) {
            for (var rows : pages.pages) {
                addPage(document, rows, digest);
            }
            // Each page has the same fixed byte length. The digest contains only reviewed pixels.
            return ReportReviewPdf.save(document, digest.digest());
        }
    }

    private static boolean invalid(int point) {
        int kind = Character.getType(point);
        return Character.isISOControl(point)
                || kind == Character.FORMAT
                || kind == Character.LINE_SEPARATOR
                || kind == Character.PARAGRAPH_SEPARATOR
                || kind == Character.UNASSIGNED
                || kind == Character.PRIVATE_USE
                || kind == Character.SURROGATE
                || point == 0x034F
                || (point >= 0x180B && point <= 0x180F)
                || (point >= 0xFE00 && point <= 0xFE0F)
                || (point >= 0xE0100 && point <= 0xE01EF)
                || (point >= 0x1F1E6 && point <= 0x1F1FF)
                || (point >= 0x1F3FB && point <= 0x1F3FF);
    }

    private static void checkGlyph(int point, Set<Integer> checked)
            throws ReportReviewPdf.UnsupportedTextException {
        if (!checked.add(point)) {
            return;
        }
        if (invalid(point) || !FONT.canDisplay(point)) {
            throw new ReportReviewPdf.UnsupportedTextException();
        }
        // Some JVM font configurations report coverage for a color emoji but paint no outline.
        if (!Character.isSpaceChar(point)
                && new TextLayout(Character.toString(point), FONT, CONTEXT).getBounds().isEmpty()) {
            throw new ReportReviewPdf.UnsupportedTextException();
        }
    }

    private record Row(TextLayout text, float x, float baseline) {}

    private static final class Layout {
        private final List<List<Row>> pages = new ArrayList<>();
        private List<Row> rows = new ArrayList<>();
        private int top = MARGIN;

        Layout() {
            pages.add(rows);
        }

        void paragraph(String source, Set<Integer> checked)
                throws ReportReviewPdf.UnsupportedTextException {
            if (source.isEmpty()) {
                append(new TextLayout(" ", FONT, CONTEXT));
                return;
            }
            var text = new StringBuilder();
            var boundaries = new BitSet();
            var clusters = ReportTextRedaction.graphemeBoundaries(source);
            int column = 0;
            for (int start = 0, end; start < source.length(); start = end) {
                end = clusters.nextSetBit(start + 1);
                if (source.charAt(start) == '\t') {
                    int spaces = 8 - column % 8;
                    boundaries.set(text.length() + 1, text.length() + spaces + 1);
                    text.append(" ".repeat(spaces));
                    column += spaces;
                } else {
                    if (source.codePointCount(start, end) > MAX_CLUSTER) {
                        throw new ReportReviewPdf.UnsupportedTextException();
                    }
                    for (int i = start; i < end; ) {
                        int point = source.codePointAt(i);
                        checkGlyph(point, checked);
                        i += Character.charCount(point);
                    }
                    text.append(source, start, end);
                    boundaries.set(text.length());
                    column++;
                }
                if (text.length() > MAX_PARAGRAPH) {
                    throw new ReportReviewPdf.UnsupportedTextException();
                }
            }
            var paragraph = new AttributedString(text.toString());
            paragraph.addAttribute(TextAttribute.FONT, FONT);
            var lines =
                    new LineBreakMeasurer(
                            paragraph.getIterator(),
                            BreakIterator.getLineInstance(Locale.ROOT),
                            CONTEXT);
            while (lines.getPosition() < text.length()) {
                int end = boundaries.previousSetBit(lines.nextOffset(LINE_WIDTH - 4));
                if (end <= lines.getPosition()) {
                    throw new ReportReviewPdf.UnsupportedTextException();
                }
                // TextLayout preserves paragraph-level bidirectional context across wrapped lines.
                append(lines.nextLayout(Float.MAX_VALUE, end, false));
            }
        }

        private void append(TextLayout text) throws ReportReviewPdf.UnsupportedTextException {
            var ink = text.getBounds();
            int ascent = (int) Math.ceil(Math.max(text.getAscent(), -ink.getMinY()));
            int descent = (int) Math.ceil(Math.max(text.getDescent(), ink.getMaxY()));
            int height = ascent + descent + (int) Math.ceil(text.getLeading()) + 5;
            if (height > HEIGHT - 2 * MARGIN || ink.getWidth() > LINE_WIDTH) {
                throw new ReportReviewPdf.UnsupportedTextException();
            }
            if (top + height > HEIGHT - MARGIN) {
                if (pages.size() == MAX_PAGES) {
                    throw new ReportReviewPdf.UnsupportedTextException();
                }
                rows = new ArrayList<>();
                pages.add(rows);
                top = MARGIN;
            }
            float x = text.isLeftToRight() ? MARGIN : WIDTH - MARGIN - text.getAdvance();
            x =
                    (float)
                            Math.max(
                                    MARGIN - ink.getMinX(),
                                    Math.min(x, WIDTH - MARGIN - ink.getMaxX()));
            rows.add(new Row(text, x, top + ascent));
            top += height;
        }
    }

    private static void addPage(PDDocument document, List<Row> rows, MessageDigest digest)
            throws IOException {
        var image = new BufferedImage(WIDTH, HEIGHT, BufferedImage.TYPE_BYTE_GRAY);
        var graphics = image.createGraphics();
        try {
            graphics.setColor(Color.WHITE);
            graphics.fillRect(0, 0, WIDTH, HEIGHT);
            graphics.setColor(Color.BLACK);
            graphics.setRenderingHint(
                    RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            graphics.setRenderingHint(
                    RenderingHints.KEY_FRACTIONALMETRICS,
                    RenderingHints.VALUE_FRACTIONALMETRICS_ON);
            for (var row : rows) {
                row.text().draw(graphics, row.x(), row.baseline());
            }
        } finally {
            graphics.dispose();
        }
        digest.update(((DataBufferByte) image.getRaster().getDataBuffer()).getData());
        var page = new PDPage(PDRectangle.A4);
        document.addPage(page);
        try (var stream = new PDPageContentStream(document, page)) {
            stream.drawImage(
                    LosslessFactory.createFromImage(document, image),
                    0,
                    0,
                    page.getMediaBox().getWidth(),
                    page.getMediaBox().getHeight());
        } finally {
            image.flush();
        }
    }
}
