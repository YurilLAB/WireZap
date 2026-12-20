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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.apache.pdfbox.cos.COSArray;
import org.apache.pdfbox.cos.COSString;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.font.PDType0Font;

/** Typeset the reviewed text in a new PDF. Complex scripts use the visual layout. */
final class ReportReviewPdf {
    private static final String FONT =
            "/org/apache/pdfbox/resources/ttf/LiberationSans-Regular.ttf";
    private static final int FONT_SIZE = 11;
    private static final int MARGIN = 48;
    private static final int LEADING = 15;
    private static final int ROWS = (int) (PDRectangle.A4.getHeight() - 2 * MARGIN) / LEADING;
    private static final int MAX_ROWS = ROWS * 512;
    private static final float LINE_WIDTH =
            (PDRectangle.A4.getWidth() - 2 * MARGIN) * 1000 / FONT_SIZE;

    private ReportReviewPdf() {}

    static final class UnsupportedTextException extends IOException {
        private static final long serialVersionUID = 1L;

        UnsupportedTextException() {
            super("This report cannot be represented in the PDF layout. Use the text export.");
        }
    }

    static final class GlyphLayoutException extends IOException {
        private static final long serialVersionUID = 1L;
    }

    record Rendered(byte[] bytes, boolean imageOnly) {}

    static byte[] render(String visible) throws IOException {
        return renderWithLayout(visible).bytes();
    }

    static Rendered renderWithLayout(String visible) throws IOException {
        if (visible.length() > ReportRecovery.MAX_TEXT_BYTES) {
            throw new UnsupportedTextException();
        }
        byte[] utf8 = visible.getBytes(StandardCharsets.UTF_8);
        if (utf8.length > ReportRecovery.MAX_TEXT_BYTES
                || visible.codePoints().anyMatch(ReportReviewPdf::invalidDisplayCodePoint)) {
            throw new UnsupportedTextException();
        }
        try (var document = new PDDocument();
                var stream = ReportReviewPdf.class.getResourceAsStream(FONT)) {
            if (stream == null) {
                throw new IOException("Missing bundled PDF typeface.");
            }
            var font = PDType0Font.load(document, stream);
            if (ReportStyledLayout.applies(visible)) {
                var digest = newDigest();
                ReportStyledLayout.render(document, font, visible, digest);
                return new Rendered(save(document, digest.digest()), false);
            }
            List<String> lines = wrap(visible, font);
            var digest = newDigest();
            for (int start = 0; start < lines.size(); start += ROWS) {
                var page = new PDPage(PDRectangle.A4);
                document.addPage(page);
                digest.update((byte) '\f');
                int end = Math.min(start + ROWS, lines.size());
                while (end > start && lines.get(end - 1).isEmpty()) {
                    end--;
                }
                if (end == start) {
                    continue;
                }
                try (var content = new PDPageContentStream(document, page)) {
                    content.beginText();
                    content.setFont(font, FONT_SIZE);
                    content.setLeading(LEADING);
                    content.newLineAtOffset(
                            MARGIN, page.getMediaBox().getHeight() - MARGIN - FONT_SIZE);
                    for (String line : lines.subList(start, end)) {
                        digest.update(line.getBytes(StandardCharsets.UTF_8));
                        digest.update((byte) '\n');
                        content.showText(line);
                        content.newLine();
                    }
                    content.endText();
                }
            }

            return new Rendered(save(document, digest.digest()), false);
        } catch (GlyphLayoutException e) {
            return new Rendered(ReportVisualPdf.render(visible), true);
        }
    }

    static boolean invalidDisplayCodePoint(int point) {
        int type = Character.getType(point);
        return (Character.isISOControl(point) && point != '\t' && point != '\n')
                || (type == Character.FORMAT && point != 0x200C && point != 0x200D)
                || type == Character.LINE_SEPARATOR
                || type == Character.PARAGRAPH_SEPARATOR
                || type == Character.SURROGATE;
    }

    static MessageDigest newDigest() throws IOException {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IOException("Cannot create PDF document identifier.", e);
        }
    }

    static byte[] save(PDDocument document, byte[] renderedDigest) throws IOException {
        // The trailer ID reflects emitted rows or pixels. Equivalent layouts share an ID.
        var identifier = new COSString(Arrays.copyOf(renderedDigest, 16));
        var ids = new COSArray();
        ids.add(identifier);
        ids.add(identifier);
        document.getDocument().setDocumentID(ids);
        var bytes = new ByteArrayOutputStream();
        var output =
                new OutputStream() {
                    private void available(int size) throws IOException {
                        if (size > 8 * 1024 * 1024 - bytes.size()) {
                            throw new UnsupportedTextException();
                        }
                    }

                    @Override
                    public void write(int value) throws IOException {
                        available(1);
                        bytes.write(value);
                    }

                    @Override
                    public void write(byte[] input, int offset, int length) throws IOException {
                        available(length);
                        bytes.write(input, offset, length);
                    }
                };
        document.save(output);
        return bytes.toByteArray();
    }

    private static List<String> wrap(String text, PDType0Font font) throws IOException {
        return wrap(text, font, LINE_WIDTH);
    }

    /**
     * Wraps {@code text} at spaces into rows of at most {@code lineWidth} font units (thousandths
     * of the font size), breaking a word only where it is longer than a row.
     */
    static List<String> wrap(String text, PDType0Font font, float lineWidth) throws IOException {
        var widths = new HashMap<Integer, Float>();
        var lines = new ArrayList<String>();
        var row = new StringBuilder();
        float width = 0;
        int lastSpace = 0;
        float widthAtSpace = 0;
        int column = 0;
        for (int offset = 0; offset < text.length(); ) {
            int point = text.codePointAt(offset);
            offset += Character.charCount(point);
            if (point == '\n') {
                appendLine(lines, row.toString());
                row.setLength(0);
                width = 0;
                lastSpace = 0;
                column = 0;
                continue;
            }
            int repeat = 1;
            if (point == '\t') {
                repeat = 8 - column % 8;
                point = ' ';
            }
            float advance = glyphWidth(point, font, widths, lineWidth);
            for (int n = 0; n < repeat; n++) {
                while (width + advance > lineWidth) {
                    int split = lastSpace == 0 ? row.length() : lastSpace;
                    appendLine(lines, row.substring(0, split));
                    row.delete(0, split);
                    width = lastSpace == 0 ? 0 : width - widthAtSpace;
                    lastSpace = 0;
                }
                row.appendCodePoint(point);
                width += advance;
                column++;
                if (point == ' ') {
                    lastSpace = row.length();
                    widthAtSpace = width;
                }
            }
        }
        if (row.length() > 0 || lines.isEmpty()) {
            appendLine(lines, row.toString());
        }
        return lines;
    }

    private static float glyphWidth(
            int point, PDType0Font font, Map<Integer, Float> widths, float lineWidth)
            throws IOException {
        Float cached = widths.get(point);
        if (cached != null) {
            return cached;
        }
        // Complex shaping, bidi text and missing glyphs need the visual layout.
        var script = Character.UnicodeScript.of(point);
        int type = Character.getType(point);
        if ((script != Character.UnicodeScript.COMMON
                        && script != Character.UnicodeScript.LATIN
                        && script != Character.UnicodeScript.GREEK
                        && script != Character.UnicodeScript.CYRILLIC)
                || type == Character.FORMAT
                || type == Character.NON_SPACING_MARK
                || type == Character.COMBINING_SPACING_MARK
                || type == Character.ENCLOSING_MARK) {
            throw new GlyphLayoutException();
        }
        float width;
        try {
            width = font.getStringWidth(Character.toString(point));
        } catch (IllegalArgumentException e) {
            throw new GlyphLayoutException();
        }
        if (width <= 0 || width > lineWidth) {
            throw new GlyphLayoutException();
        }
        widths.put(point, width);
        return width;
    }

    private static void appendLine(List<String> lines, String row) throws UnsupportedTextException {
        if (lines.size() >= MAX_ROWS) {
            throw new UnsupportedTextException();
        }
        lines.add(row.stripTrailing());
    }
}
