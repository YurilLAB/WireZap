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

import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.BitSet;
import java.util.Locale;
import java.util.Properties;

/** Unicode 18 extended grapheme boundaries (UAX #29 revision 49), indexed in UTF-16 units. */
final class ReportGraphemes {
    private enum Gcb {
        OTHER,
        CR,
        LF,
        CONTROL,
        EXTEND,
        ZWJ,
        REGIONAL_INDICATOR,
        PREPEND,
        SPACINGMARK,
        L,
        V,
        T,
        LV,
        LVT;

        boolean endsCluster() {
            return this == CR || this == LF || this == CONTROL;
        }
    }

    // Allocate only the 256-code-point blocks that contain assigned grapheme properties.
    private static final Gcb[][] CLASSES = new Gcb[(Character.MAX_CODE_POINT >>> 8) + 1][];
    private static final BitSet PICTOGRAPHS;
    private static final BitSet LINKERS;
    private static final BitSet INDIC_EXTENDERS;
    private static final BitSet CONSONANTS;

    static {
        Properties properties = load("ReportGraphemeBreak.properties");
        PICTOGRAPHS = ranges(properties, "Extended_Pictographic");
        for (String property : properties.stringPropertyNames()) {
            if (property.equals("Extended_Pictographic")) {
                continue;
            }
            Gcb gcb = Gcb.valueOf(property.toUpperCase(Locale.ROOT));
            BitSet points = ranges(properties, property);
            for (int c = points.nextSetBit(0); c >= 0; c = points.nextSetBit(c + 1)) {
                if (CLASSES[c >>> 8] == null) {
                    CLASSES[c >>> 8] = new Gcb[256];
                }
                CLASSES[c >>> 8][c & 255] = gcb;
            }
        }
        var indic = load("ReportTextRedactionIndic.properties");
        LINKERS = ranges(indic, "Linker");
        INDIC_EXTENDERS = ranges(indic, "Extend");
        CONSONANTS = ranges(indic, "Consonant");
    }

    private ReportGraphemes() {}

    private static Properties load(String resource) {
        var properties = new Properties();
        try (var stream = ReportGraphemes.class.getResourceAsStream(resource)) {
            if (stream == null) {
                throw new IOException("Missing Unicode property resource " + resource);
            }
            properties.load(stream);
            return properties;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static BitSet ranges(Properties properties, String key) {
        var result = new BitSet();
        for (String range : properties.getProperty(key).split(" +")) {
            String[] ends = range.split("-");
            int first = Integer.parseInt(ends[0], 16);
            int last = ends.length == 1 ? first : Integer.parseInt(ends[1], 16);
            result.set(first, last + 1);
        }
        return result;
    }

    private static Gcb classify(int point) {
        // Each precomposed Hangul LV syllable starts a block of 28, followed by its LVT forms.
        if (point >= 0xAC00 && point <= 0xD7A3) {
            return (point - 0xAC00) % 28 == 0 ? Gcb.LV : Gcb.LVT;
        }
        // A lone UTF-16 surrogate is not a Unicode scalar. Keep it isolated, as the JDK did.
        if (point >= Character.MIN_SURROGATE && point <= Character.MAX_SURROGATE) {
            return Gcb.CONTROL;
        }
        Gcb[] page = CLASSES[point >>> 8];
        if (page == null || page[point & 255] == null) {
            return Gcb.OTHER;
        }
        return page[point & 255];
    }

    static BitSet boundaries(String source) {
        var boundaries = new BitSet(source.length() + 1);
        boundaries.set(0);
        Gcb previous = Gcb.OTHER;
        boolean afterLinker = false;
        boolean afterPictograph = false;
        boolean afterEmojiJoiner = false;
        boolean oddRegionalCount = false;
        for (int offset = 0; offset < source.length(); ) {
            int point = source.codePointAt(offset);
            Gcb current = classify(point);
            boolean pictograph = PICTOGRAPHS.get(point);
            if (breakBetween(previous, current)
                    && !(afterLinker && CONSONANTS.get(point)) // GB9c: Linker Extend* × Consonant
                    && !(afterEmojiJoiner && pictograph) // GB11: ExtPict Extend* ZWJ × ExtPict
                    && !(oddRegionalCount && current == Gcb.REGIONAL_INDICATOR)) { // GB12/13
                boundaries.set(offset);
            }
            afterLinker = LINKERS.get(point) || (afterLinker && INDIC_EXTENDERS.get(point));
            afterEmojiJoiner = current == Gcb.ZWJ && afterPictograph;
            afterPictograph = pictograph || (current == Gcb.EXTEND && afterPictograph);
            oddRegionalCount = current == Gcb.REGIONAL_INDICATOR && !oddRegionalCount;
            previous = current;
            offset += Character.charCount(point);
        }
        boundaries.set(source.length());
        return boundaries;
    }

    private static boolean breakBetween(Gcb left, Gcb right) {
        if (left == Gcb.CR && right == Gcb.LF) { // GB3
            return false;
        }
        if (left.endsCluster() || right.endsCluster()) { // GB4/5
            return true;
        }
        if (left == Gcb.L
                && (right == Gcb.L
                        || right == Gcb.V
                        || right == Gcb.LV
                        || right == Gcb.LVT)) { // GB6
            return false;
        }
        if ((left == Gcb.LV || left == Gcb.V) && (right == Gcb.V || right == Gcb.T)) { // GB7
            return false;
        }
        if ((left == Gcb.LVT || left == Gcb.T) && right == Gcb.T) { // GB8
            return false;
        }
        return right != Gcb.EXTEND
                && right != Gcb.ZWJ
                && right != Gcb.SPACINGMARK
                && left != Gcb.PREPEND; // GB9, 9a, 9b
    }
}
