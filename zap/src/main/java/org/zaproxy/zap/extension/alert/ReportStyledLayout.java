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
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.font.PDType0Font;
import org.apache.pdfbox.pdmodel.graphics.state.RenderingMode;
import org.parosproxy.paros.Constant;

/**
 * The recipient PDF of a report written with a few Markdown-style marks, such as the {@link
 * FindingsReport}: it applies when the first line starts with {@code # }.
 *
 * <ul>
 *   <li>{@code # }, {@code ## }, {@code ### } and {@code #### } start a title, a section, a finding
 *       and a label. A finding that starts with a risk level, as in "High risk: ...", shows it as a
 *       coloured tag.
 *   <li>{@code - } starts a list item.
 *   <li>Four leading spaces quote a line, such as evidence.
 *   <li>{@code [REDACTED]} is drawn on a solid bar.
 * </ul>
 *
 * <p>The marks themselves are not drawn; every other character of the text is, in reading order,
 * and nothing is added to it.
 */
final class ReportStyledLayout {

    private static final float LEFT = 62;
    private static final float RIGHT = 62;
    private static final float TOP = 64;
    private static final float BOTTOM = 58;
    private static final float WIDTH = PDRectangle.A4.getWidth() - LEFT - RIGHT;

    /** About as many rows as the plain layout allows. */
    private static final int MAX_ROWS = 26_000;

    static final Color INK = new Color(0x1F2A2A);
    static final Color TEAL = new Color(0x175953);
    static final Color RULE = new Color(0xB4CFCA);
    static final Color PAPER = Color.WHITE;

    /** Tag colours by risk: informational, low, medium, high. */
    static final Color[] RISK = {
        new Color(0x3C5A78), new Color(0x7A6A12), new Color(0xB45F06), new Color(0xA3271F)
    };

    enum Kind {
        TITLE(20, 26, true, TEAL, 0, 0),
        SECTION(14, 19, true, TEAL, 20, 0),
        FINDING(12, 17, true, INK, 16, 0),
        LABEL(10.5f, 15, true, TEAL, 8, 0),
        BODY(10.5f, 15, false, INK, 0, 0),
        ITEM(10.5f, 15, false, INK, 0, 14),
        QUOTE(9.5f, 13.5f, false, INK, 0, 14),
        // A numbered item ("1. "): its number at the margin, its text in line after it.
        NUMBERED(10.5f, 15, false, INK, 0, 18);

        final float size;
        final float leading;
        final boolean bold;
        final Color color;
        final float before;
        final float indent;

        Kind(float size, float leading, boolean bold, Color color, float before, float indent) {
            this.size = size;
            this.leading = leading;
            this.bold = bold;
            this.color = color;
            this.before = before;
            this.indent = indent;
        }
    }

    /**
     * One wrapped row: {@code first} marks the first row of its line, {@code risk} the risk of a
     * tagged finding (or -1) and {@code tag} the tag's text.
     */
    record Row(Kind kind, String text, boolean first, int risk, String tag, boolean gapBefore) {}

    private ReportStyledLayout() {}

    static boolean applies(String visible) {
        return visible.stripLeading().startsWith("# ");
    }

    /** The rows of {@code visible}, wrapped to the page. */
    static List<Row> rows(String visible, PDType0Font font) throws IOException {
        var rows = new ArrayList<Row>();
        boolean gap = false;
        for (String line : visible.split("\n", -1)) {
            if (line.isBlank()) {
                gap = !rows.isEmpty();
                continue;
            }
            Kind kind = Kind.BODY;
            String rest = line.stripTrailing();
            if (rest.startsWith("#### ")) {
                kind = Kind.LABEL;
                rest = rest.substring(5);
            } else if (rest.startsWith("### ")) {
                kind = Kind.FINDING;
                rest = rest.substring(4);
            } else if (rest.startsWith("## ")) {
                kind = Kind.SECTION;
                rest = rest.substring(3);
            } else if (rest.startsWith("# ")) {
                kind = Kind.TITLE;
                rest = rest.substring(2);
            } else if (rest.startsWith("- ")) {
                kind = Kind.ITEM;
                rest = rest.substring(2);
            } else if (rest.startsWith("    ")) {
                kind = Kind.QUOTE;
                rest = rest.substring(4);
            }
            String number = "";
            var numbered = NUMBERED.matcher(rest);
            if (kind == Kind.BODY && numbered.lookingAt()) {
                kind = Kind.NUMBERED;
                number = numbered.group(1);
                rest = rest.substring(numbered.end());
            }
            rest = rest.strip();
            if (rest.isEmpty()) {
                continue;
            }
            int risk = -1;
            String tag = "";
            if (kind == Kind.FINDING) {
                for (int level = RISK.length - 1; level >= 0; level--) {
                    String prefix = riskPrefix(level);
                    if (rest.startsWith(prefix) && rest.length() > prefix.length()) {
                        risk = level;
                        tag = prefix.substring(0, prefix.length() - 2).strip();
                        rest = rest.substring(prefix.length()).strip();
                        break;
                    }
                }
            }
            float tagWidth = risk < 0 ? 0 : tagWidth(font, tag);
            float width = (WIDTH - kind.indent - tagWidth) * 1000 / kind.size;
            boolean first = true;
            for (String row : ReportReviewPdf.wrap(rest, font, width)) {
                if (rows.size() >= MAX_ROWS) {
                    throw new ReportReviewPdf.UnsupportedTextException();
                }
                String label = kind == Kind.NUMBERED ? number : tag;
                rows.add(new Row(kind, row, first, risk, first ? label : "", first && gap));
                first = false;
            }
            gap = false;
        }
        return rows;
    }

    private static final java.util.regex.Pattern NUMBERED =
            java.util.regex.Pattern.compile("(\\d{1,3}\\.) ");

    /** "High risk: " in the desktop's language, as {@link FindingsReport} writes it. */
    private static String riskPrefix(int risk) {
        String english = new String[] {"Informational", "Low", "Medium", "High"}[risk] + " risk: ";
        if (Constant.messages == null) {
            return english;
        }
        String local =
                Constant.messages.getString(
                        "wirezap.findings.heading", FindingsReport.riskName(risk), "");
        // Without the desktop's messages, as in some tests, the English heading applies.
        return local == null || local.strip().length() < 2 || !local.endsWith(": ")
                ? english
                : local;
    }

    private static final float TAG_SIZE = 8.5f;
    private static final float TAG_PAD = 5;
    private static final float TAG_GAP = 7;

    private static float tagWidth(PDType0Font font, String tag) throws IOException {
        return font.getStringWidth(tag) / 1000 * TAG_SIZE + 2 * TAG_PAD + TAG_GAP;
    }

    static void render(PDDocument document, PDType0Font font, String visible, MessageDigest digest)
            throws IOException {
        var rows = rows(visible, font);
        var pen = new Pen(document, font, digest);
        try {
            for (int i = 0; i < rows.size(); i++) {
                Row row = rows.get(i);
                if (row.first()) {
                    float before = row.kind().before + (row.gapBefore() ? 6 : 0);
                    // A heading stays with at least two rows of what follows it.
                    float keep =
                            row.kind() == Kind.BODY
                                            || row.kind() == Kind.ITEM
                                            || row.kind() == Kind.NUMBERED
                                            || row.kind() == Kind.QUOTE
                                    ? row.kind().leading
                                    : row.kind().leading + 2 * Kind.BODY.leading;
                    pen.space(before, keep);
                }
                pen.row(row);
            }
        } finally {
            pen.close();
        }
    }

    /** Writes rows down the pages, starting a page when one is full. */
    private static final class Pen {
        private final PDDocument document;
        private final PDType0Font font;
        private final MessageDigest digest;
        private PDPageContentStream content;
        private float y;
        private boolean pageStart;
        // The risk tag of the finding heading being written: its later rows start where its text
        // does, after the tag.
        private String findingTag = "";

        Pen(PDDocument document, PDType0Font font, MessageDigest digest) throws IOException {
            this.document = document;
            this.font = font;
            this.digest = digest;
            newPage();
        }

        private void newPage() throws IOException {
            close();
            var page = new PDPage(PDRectangle.A4);
            document.addPage(page);
            digest.update((byte) '\f');
            content = new PDPageContentStream(document, page);
            y = page.getMediaBox().getHeight() - TOP;
            pageStart = true;
        }

        void close() throws IOException {
            if (content != null) {
                content.close();
                content = null;
            }
        }

        void space(float before, float keep) throws IOException {
            if (!pageStart) {
                y -= before;
            }
            if (y - keep < BOTTOM) {
                newPage();
            }
        }

        void row(Row row) throws IOException {
            Kind kind = row.kind();
            if (y - kind.leading < BOTTOM) {
                newPage();
            }
            y -= kind.leading;
            pageStart = false;
            digest.update((byte) kind.ordinal());
            digest.update(row.tag().getBytes(StandardCharsets.UTF_8));
            digest.update((byte) 0);
            digest.update(row.text().getBytes(StandardCharsets.UTF_8));
            digest.update((byte) '\n');

            float x = LEFT + kind.indent;
            if (kind == Kind.ITEM && row.first()) {
                dot(LEFT + 4, y + kind.size * 0.32f, 1.7f, TEAL);
            }
            if (kind == Kind.NUMBERED && row.first()) {
                text(row.tag(), LEFT, y, kind);
            }
            if (kind == Kind.QUOTE) {
                content.setNonStrokingColor(RULE);
                content.addRect(LEFT + 3, y - 3.5f, 2, kind.leading);
                content.fill();
            }
            if (row.risk() >= 0) {
                if (row.first()) {
                    tag(row.tag(), x, y, RISK[row.risk()]);
                    findingTag = row.tag();
                }
                x += tagWidth(font, findingTag);
            }
            text(row.text(), x, y, kind);
            if (row.first() && kind == Kind.TITLE) {
                rule(y - 9, 1.4f, TEAL);
                y -= 10;
            } else if (row.first() && kind == Kind.SECTION) {
                rule(y - 6, 0.6f, RULE);
                y -= 5;
            }
        }

        /** Draws {@code value}, with each {@code [REDACTED]} on a solid bar. */
        private void text(String value, float x, float baseline, Kind kind) throws IOException {
            String marker = ReportTextRedaction.MARKER;
            int from = 0;
            float at = x;
            while (from < value.length()) {
                int next = value.indexOf(marker, from);
                if (next < 0) {
                    show(value.substring(from), at, baseline, kind, kind.color);
                    return;
                }
                if (next > from) {
                    at = show(value.substring(from, next), at, baseline, kind, kind.color);
                }
                float width = font.getStringWidth(marker) / 1000 * kind.size;
                content.setNonStrokingColor(INK);
                content.addRect(
                        at - 1.5f, baseline - kind.size * 0.24f, width + 3, kind.size * 1.08f);
                content.fill();
                // Clear of the bar, so the next character does not touch it.
                at = show(marker, at, baseline, kind, PAPER) + 2.5f;
                from = next + marker.length();
            }
        }

        /** Shows one run of text and returns where the next one starts. */
        private float show(String value, float x, float baseline, Kind kind, Color color)
                throws IOException {
            content.beginText();
            content.setFont(font, kind.size);
            content.setNonStrokingColor(color);
            if (kind.bold) {
                // The bundled typeface has no bold cut: a thin outline thickens the strokes.
                content.setRenderingMode(RenderingMode.FILL_STROKE);
                content.setStrokingColor(color);
                content.setLineWidth(kind.size * 0.03f);
            } else {
                content.setRenderingMode(RenderingMode.FILL);
            }
            content.newLineAtOffset(x, baseline);
            content.showText(value);
            content.endText();
            return x + font.getStringWidth(value) / 1000 * kind.size;
        }

        private void tag(String label, float x, float baseline, Color color) throws IOException {
            float width = font.getStringWidth(label) / 1000 * TAG_SIZE + 2 * TAG_PAD;
            float height = TAG_SIZE + 5;
            float bottom = baseline - 3;
            content.setNonStrokingColor(color);
            rounded(x, bottom, width, height, height / 2);
            content.fill();
            content.beginText();
            content.setFont(font, TAG_SIZE);
            content.setNonStrokingColor(PAPER);
            content.setRenderingMode(RenderingMode.FILL_STROKE);
            content.setStrokingColor(PAPER);
            content.setLineWidth(0.2f);
            content.newLineAtOffset(x + TAG_PAD, bottom + 3.6f);
            content.showText(label);
            content.endText();
        }

        private void rule(float at, float thickness, Color color) throws IOException {
            content.setNonStrokingColor(color);
            content.addRect(LEFT, at, WIDTH, thickness);
            content.fill();
        }

        /** A circle from four Bezier curves. */
        private void dot(float cx, float cy, float r, Color color) throws IOException {
            float k = 0.5523f * r;
            content.setNonStrokingColor(color);
            content.moveTo(cx + r, cy);
            content.curveTo(cx + r, cy + k, cx + k, cy + r, cx, cy + r);
            content.curveTo(cx - k, cy + r, cx - r, cy + k, cx - r, cy);
            content.curveTo(cx - r, cy - k, cx - k, cy - r, cx, cy - r);
            content.curveTo(cx + k, cy - r, cx + r, cy - k, cx + r, cy);
            content.fill();
        }

        private void rounded(float x, float y, float w, float h, float r) throws IOException {
            float k = 0.5523f * r;
            content.moveTo(x + r, y);
            content.lineTo(x + w - r, y);
            content.curveTo(x + w - r + k, y, x + w, y + r - k, x + w, y + r);
            content.lineTo(x + w, y + h - r);
            content.curveTo(x + w, y + h - r + k, x + w - r + k, y + h, x + w - r, y + h);
            content.lineTo(x + r, y + h);
            content.curveTo(x + r - k, y + h, x, y + h - r + k, x, y + h - r);
            content.lineTo(x, y + r);
            content.curveTo(x, y + r - k, x + r - k, y, x + r, y);
            content.closePath();
        }
    }
}
