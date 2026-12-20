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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.zaproxy.zap.extension.alert.ReportTextFormsFuzzUnitTest.show;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.TreeMap;
import java.util.zip.CRC32;
import java.util.zip.Deflater;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Seeded tests of {@link ReportReviewFiles} with hostile input files, crafted ZIP archives and
 * random export sequences in a folder that already holds files, directories and links. See {@link
 * ReportFuzz} for a longer campaign.
 */
class ReportReviewFilesFuzzUnitTest {

    @TempDir Path root;

    @Test
    void readTextDecodesStrictUtf8AndRejectsHiddenControls() throws Exception {
        long seed = ReportFuzz.seed(8_080);
        Random random = new Random(seed);
        int iterations = ReportFuzz.iterations(800);
        Path file = root.resolve("report.json");
        for (int run = 0; run < iterations; run++) {
            byte[] bytes = randomTextBytes(random);
            Files.write(file, bytes);
            String context =
                    "seed " + seed + " run " + run + ": " + HexFormat.of().formatHex(bytes);
            String expected = reference(bytes);
            if (expected == null) {
                assertThrows(IOException.class, () -> ReportReviewFiles.readText(file), context);
            } else {
                assertEquals(expected, ReportReviewFiles.readText(file), context);
            }
        }
    }

    /** UTF-8 with mistakes: bad sequences, controls, marks, line endings and BOMs. */
    private static byte[] randomTextBytes(Random random) {
        var out = new ByteArrayOutputStream();
        if (random.nextInt(4) == 0) {
            out.writeBytes(new byte[] {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF});
        }
        String[] pieces = {
            "a",
            "é",
            "王",
            "🔒",
            "\r\n",
            "\r",
            "\n",
            "\t",
            " ",
            "\u202E",
            "\u2066",
            "\u200E",
            "\u061C",
            "\u200B",
            "\u200D",
            "\uFEFF",
            "\u0085",
            "\u001B",
            "\u0000",
            "\u2028",
            "\u00AD",
            "x\u0301",
            "\uDB40\uDC73",
            "\uDB40\uDC7F",
            "\u2060"
        };
        for (int n = random.nextInt(20); n > 0; n--) {
            if (random.nextInt(6) == 0) {
                byte[] noise = new byte[1 + random.nextInt(3)];
                random.nextBytes(noise);
                out.writeBytes(noise);
            } else {
                out.writeBytes(
                        pieces[random.nextInt(pieces.length)].getBytes(StandardCharsets.UTF_8));
            }
        }
        return out.toByteArray();
    }

    /** What the viewer should show, or null if the file must be refused. */
    private static String reference(byte[] bytes) {
        String text;
        try {
            text =
                    StandardCharsets.UTF_8
                            .newDecoder()
                            .onMalformedInput(CodingErrorAction.REPORT)
                            .onUnmappableCharacter(CodingErrorAction.REPORT)
                            .decode(ByteBuffer.wrap(bytes))
                            .toString();
        } catch (IOException e) {
            return null;
        }
        if (text.startsWith("\uFEFF")) {
            text = text.substring(1);
        }
        text = text.replace("\r\n", "\n").replace('\r', '\n');
        for (int i = 0; i < text.length(); ) {
            int c = text.codePointAt(i);
            i += Character.charCount(c);
            boolean control = Character.getType(c) == Character.CONTROL && c != '\n' && c != '\t';
            boolean tag = c >= 0xE0000 && c <= 0xE007F;
            boolean bidi =
                    c == '\u061C'
                            || c == '\u200E'
                            || c == '\u200F'
                            || (c >= '\u202A' && c <= '\u202E')
                            || (c >= '\u2066' && c <= '\u206F')
                            || c == '\uFEFF';
            if (control || bidi || tag) {
                return null;
            }
        }
        return text;
    }

    @Test
    void savedTextReadsBackExactly() throws Exception {
        long seed = ReportFuzz.seed(4_040);
        Random random = new Random(seed);
        int iterations = ReportFuzz.slowIterations(100);
        for (int run = 0; run < iterations; run++) {
            String text;
            do {
                text = reference(randomTextBytes(random));
            } while (text == null);
            Path folder = Files.createDirectory(root.resolve("share-" + run));
            ReportReviewFiles.writeShare(folder, text);
            assertEquals(
                    text,
                    ReportReviewFiles.readText(folder.resolve(ReportReviewFiles.SHARE_NAME)),
                    "seed " + seed + " run " + run + ": " + show(text));
        }
    }

    @Test
    void hostileArchivesAreRefusedWithoutSideEffects() throws Exception {
        long seed = ReportFuzz.seed(90_210);
        Random random = new Random(seed);
        int iterations = ReportFuzz.iterations(1200);
        Path folder = Files.createDirectory(root.resolve("archives"));
        Path file = folder.resolve("recipient.zip");
        assertTimeoutPreemptively(
                Duration.ofMillis(30_000 + iterations * 10L),
                () -> {
                    for (int run = 0; run < iterations; run++) {
                        String content = run % 2 == 0 ? "{\"counts\": [1, 2]}" : "finding é";
                        String name = run % 2 == 0 ? "report.json" : "finding.txt";
                        byte[] valid = archive(content, name);
                        byte[] hostile = mutate(valid, content, name, random);
                        Files.write(file, hostile);
                        String context =
                                "seed "
                                        + seed
                                        + " run "
                                        + run
                                        + ": "
                                        + HexFormat.of().formatHex(hostile);
                        try {
                            String read = ReportReviewFiles.readText(file);
                            // Only changes to fields WireZap does not read, such as the time, can
                            // leave a readable archive. Its text must be the member's.
                            assertTrue(onlyUncheckedFieldsDiffer(valid, hostile, name), context);
                            assertEquals(content, read, context);
                        } catch (IOException expected) {
                            // Refused.
                        } catch (RuntimeException e) {
                            throw new AssertionError(context, e);
                        }
                        try (var entries = Files.list(folder)) {
                            assertEquals(List.of(file), entries.toList(), context);
                        }
                    }
                });
    }

    /**
     * True if the archives differ only in fields that do not change what is read: versions, times,
     * attributes, and general purpose flags other than encryption and a data descriptor.
     */
    private static boolean onlyUncheckedFieldsDiffer(byte[] valid, byte[] hostile, String name) {
        if (valid.length != hostile.length) {
            return false;
        }
        int central = valid.length - ZipEntry.ENDHDR - ZipEntry.CENHDR - name.length();
        var unchecked = new java.util.BitSet();
        unchecked.set(ZipEntry.LOCVER, ZipEntry.LOCVER + 2);
        unchecked.set(ZipEntry.LOCTIM, ZipEntry.LOCTIM + 4);
        unchecked.set(central + ZipEntry.CENVEM, central + ZipEntry.CENVER + 2);
        unchecked.set(central + ZipEntry.CENFLG, central + ZipEntry.CENFLG + 2);
        unchecked.set(central + ZipEntry.CENTIM, central + ZipEntry.CENTIM + 4);
        unchecked.set(central + ZipEntry.CENDSK, central + ZipEntry.CENATX + 4);
        for (int i = 0; i < valid.length; i++) {
            int changed = (valid[i] ^ hostile[i]) & 0xFF;
            boolean flags = i == ZipEntry.LOCFLG && (changed & 0x09) == 0;
            if (changed != 0 && !unchecked.get(i) && !flags && i != ZipEntry.LOCFLG + 1) {
                return false;
            }
        }
        return true;
    }

    /** One stored member, written the way the recipient commands write it. */
    static byte[] archive(String content, String... names) throws IOException {
        byte[] data = content.getBytes(StandardCharsets.UTF_8);
        var crc = new CRC32();
        crc.update(data);
        var bytes = new ByteArrayOutputStream();
        try (var out = new ZipOutputStream(bytes)) {
            for (String name : names) {
                var entry = new ZipEntry(name);
                entry.setMethod(ZipEntry.STORED);
                entry.setTimeLocal(java.time.LocalDateTime.of(1980, 1, 1, 0, 0));
                entry.setSize(data.length);
                entry.setCrc(crc.getValue());
                out.putNextEntry(entry);
                out.write(data);
                out.closeEntry();
            }
        }
        return bytes.toByteArray();
    }

    private static byte[] mutate(byte[] valid, String content, String name, Random random)
            throws IOException {
        int nameLength = name.length();
        int data = ZipEntry.LOCHDR + nameLength;
        int central = data + content.getBytes(StandardCharsets.UTF_8).length;
        int end = valid.length - ZipEntry.ENDHDR;
        byte[] result = valid.clone();
        var fields = ByteBuffer.wrap(result).order(ByteOrder.LITTLE_ENDIAN);
        switch (random.nextInt(9)) {
            case 0 -> {
                for (int n = 1 + random.nextInt(3); n > 0; n--) {
                    int bit = random.nextInt(result.length * 8);
                    result[bit / 8] ^= (byte) (1 << (bit % 8));
                }
            }
            case 1 -> {
                // A header field set to an edge value.
                int[] offsets = {
                    ZipEntry.LOCVER,
                    ZipEntry.LOCFLG,
                    ZipEntry.LOCHOW,
                    ZipEntry.LOCCRC,
                    ZipEntry.LOCSIZ,
                    ZipEntry.LOCLEN,
                    ZipEntry.LOCNAM,
                    ZipEntry.LOCEXT,
                    central + ZipEntry.CENFLG,
                    central + ZipEntry.CENHOW,
                    central + ZipEntry.CENSIZ,
                    central + ZipEntry.CENLEN,
                    central + ZipEntry.CENNAM,
                    central + ZipEntry.CENEXT,
                    central + ZipEntry.CENCOM,
                    central + ZipEntry.CENOFF,
                    end + ZipEntry.ENDSUB,
                    end + ZipEntry.ENDTOT,
                    end + ZipEntry.ENDSIZ,
                    end + ZipEntry.ENDOFF,
                    end + ZipEntry.ENDCOM
                };
                int offset = offsets[random.nextInt(offsets.length)];
                int[] values = {0, 1, 8, 9, 0x0800, 0x0808, 0xFFFF, 0xFFFFFFFF, 0x7FFFFFFF, -2};
                int value = values[random.nextInt(values.length)];
                boolean wide =
                        offset == ZipEntry.LOCCRC
                                || offset == ZipEntry.LOCSIZ
                                || offset == ZipEntry.LOCLEN
                                || offset >= central + ZipEntry.CENSIZ
                                        && offset <= central + ZipEntry.CENLEN
                                || offset == central + ZipEntry.CENOFF
                                || offset == end + ZipEntry.ENDSIZ
                                || offset == end + ZipEntry.ENDOFF;
                if (wide) {
                    fields.putInt(offset, value);
                } else {
                    fields.putShort(offset, (short) value);
                }
            }
            case 2 -> result = Arrays.copyOf(valid, random.nextInt(valid.length));
            case 3 -> {
                byte[] extra = new byte[1 + random.nextInt(64)];
                random.nextBytes(extra);
                int at = random.nextInt(valid.length + 1);
                result = new byte[valid.length + extra.length];
                System.arraycopy(valid, 0, result, 0, at);
                System.arraycopy(extra, 0, result, at, extra.length);
                System.arraycopy(valid, at, result, at + extra.length, valid.length - at);
            }
            case 4 -> {
                String[] hostile = {
                    "../" + name,
                    "/" + name,
                    name + "/",
                    "./" + name,
                    "sub/" + name,
                    name.toUpperCase(java.util.Locale.ROOT),
                    name + " ",
                    name + "\u0000",
                    "..\\" + name,
                    name.replace('.', '․'),
                    "C:" + name
                };
                result = archive(content, hostile[random.nextInt(hostile.length)]);
            }
            case 5 -> result = twoMembers(content, name, random.nextBoolean());
            case 6 -> result = random.nextBoolean() ? bomb(name) : deflated(content, name, false);
            case 7 -> {
                // An archive comment or trailing bytes after the end record.
                result = Arrays.copyOf(valid, valid.length + 1 + random.nextInt(16));
                if (random.nextBoolean()) {
                    fields = ByteBuffer.wrap(result).order(ByteOrder.LITTLE_ENDIAN);
                    fields.putShort(end + ZipEntry.ENDCOM, (short) (result.length - valid.length));
                }
            }
            default -> {
                // Change bytes WireZap does not check: times, attributes and versions made by.
                int[] offsets = {
                    ZipEntry.LOCTIM,
                    ZipEntry.LOCTIM + 2,
                    central + ZipEntry.CENTIM,
                    central + ZipEntry.CENVEM,
                    central + ZipEntry.CENATX
                };
                fields.putShort(offsets[random.nextInt(offsets.length)], (short) random.nextInt());
            }
        }
        return result;
    }

    /** Two members: a duplicate of the report's name, or the other recipient name. */
    private static byte[] twoMembers(String content, String name, boolean duplicate)
            throws IOException {
        if (!duplicate) {
            return archive(
                    content, name, name.equals("finding.txt") ? "report.json" : "finding.txt");
        }
        // ZipOutputStream refuses duplicate names, so write another name of the same length and
        // then rename it in both headers.
        String other = name.substring(0, name.length() - 1) + "_";
        byte[] result = archive(content, name, other);
        byte[] from = other.getBytes(StandardCharsets.US_ASCII);
        byte[] to = name.getBytes(StandardCharsets.US_ASCII);
        for (int i = 0; i + from.length <= result.length; i++) {
            if (Arrays.equals(result, i, i + from.length, from, 0, from.length)) {
                System.arraycopy(to, 0, result, i, to.length);
            }
        }
        return result;
    }

    private static final Map<String, byte[]> BOMBS = new java.util.concurrent.ConcurrentHashMap<>();

    private static byte[] bomb(String name) {
        return BOMBS.computeIfAbsent(
                name,
                key -> {
                    try {
                        return deflated("", key, true);
                    } catch (IOException e) {
                        throw new java.io.UncheckedIOException(e);
                    }
                });
    }

    /** A compressed member that inflates far beyond the size limit, or a small one. */
    private static byte[] deflated(String content, String name, boolean bomb) throws IOException {
        byte[] data = bomb ? new byte[16 << 20] : content.getBytes(StandardCharsets.UTF_8);
        var bytes = new ByteArrayOutputStream();
        try (var out = new ZipOutputStream(bytes)) {
            out.setLevel(Deflater.BEST_COMPRESSION);
            out.putNextEntry(new ZipEntry(name));
            out.write(data);
            out.closeEntry();
        }
        return bytes.toByteArray();
    }

    @Test
    void exportsNeverReplaceFilesMixFoldersOrWriteOutsideTheFolder() throws Exception {
        assumeTrue(
                Files.getFileStore(root).supportsFileAttributeView(PosixFileAttributeView.class));
        long seed = ReportFuzz.seed(31_415);
        Random random = new Random(seed);
        int iterations = ReportFuzz.slowIterations(40);
        Path outside = Files.createDirectory(root.resolve("outside"));
        Path secret = Files.writeString(outside.resolve("private.txt"), "outside the folder");
        String[] names = {
            ReportReviewFiles.SHARE_NAME,
            ReportReviewFiles.PDF_NAME,
            ReportReviewFiles.DRAFT_NAME,
            ReportReviewFiles.RECOVERY_NAME,
            RedactedAlertSummary.FILE_NAME,
            ".wirezap-review.pending"
        };
        char[] password = "a private test passphrase".toCharArray();
        int recoveries = 0;
        for (int run = 0; run < iterations; run++) {
            Path folder = Files.createDirectory(root.resolve("export-" + run));
            for (String name : names) {
                if (random.nextInt(4) == 0) {
                    Path path = folder.resolve(name);
                    switch (random.nextInt(4)) {
                        case 0 -> Files.writeString(path, "earlier " + name);
                        case 1 -> Files.createDirectory(path);
                        case 2 -> Files.createSymbolicLink(path, secret);
                        default -> Files.createSymbolicLink(path, outside);
                    }
                }
            }
            for (int op = 0; op < 4; op++) {
                Map<String, String> before = snapshot(folder);
                Map<String, String> outsideBefore = snapshot(outside);
                String context = "seed " + seed + " run " + run + " op " + op + " " + before;
                int choice = random.nextInt(6);
                if (choice == 5 && recoveries >= Math.max(2, iterations / 20)) {
                    choice = 0;
                }
                String written;
                try {
                    written =
                            switch (choice) {
                                case 0 -> {
                                    ReportReviewFiles.writeShare(folder, "public " + run);
                                    yield ReportReviewFiles.SHARE_NAME;
                                }
                                case 1 -> {
                                    new RedactedAlertSummary(run, op, 0, 0, 0, 0).write(folder);
                                    yield RedactedAlertSummary.FILE_NAME;
                                }
                                case 2 -> {
                                    ReportReviewFiles.savePdf(folder, "public " + (run % 3));
                                    yield ReportReviewFiles.PDF_NAME;
                                }
                                case 3 -> {
                                    ReportReviewFiles.saveEmailDraft(
                                            folder,
                                            "public " + (run % 3),
                                            new ReportReviewFiles.DraftText("Subject", "Body"));
                                    yield ReportReviewFiles.DRAFT_NAME;
                                }
                                case 4 -> {
                                    ReportReviewFiles.writeShare(
                                            folder.resolve(names[random.nextInt(names.length)]),
                                            "public");
                                    yield "(nested)";
                                }
                                default -> {
                                    recoveries++;
                                    ReportReviewFiles.writeRecovery(folder, "original", password);
                                    yield ReportReviewFiles.RECOVERY_NAME;
                                }
                            };
                } catch (IOException | GeneralSecurityException e) {
                    written = null;
                } catch (RuntimeException e) {
                    throw new AssertionError(context, e);
                }
                Map<String, String> after = snapshot(folder);
                assertEquals(outsideBefore, snapshot(outside), context + " changed outside");
                for (var entry : before.entrySet()) {
                    // A nested folder can gain the new file inside it, but no entry changes.
                    if (!entry.getKey().contains("/")) {
                        assertEquals(entry.getValue(), after.get(entry.getKey()), context);
                    }
                }
                for (var entry : after.entrySet()) {
                    if (!before.containsKey(entry.getKey())) {
                        // Only the exported file is new: no staging file is left behind.
                        String file = entry.getKey().substring(entry.getKey().lastIndexOf('/') + 1);
                        assertTrue(
                                written != null
                                        && (file.equals(written)
                                                || "(nested)".equals(written)
                                                        && file.equals(
                                                                ReportReviewFiles.SHARE_NAME)),
                                context + " unexpected " + entry.getKey());
                    }
                }
                if (written != null
                        && !"(nested)".equals(written)
                        && !before.containsKey(written)) {
                    Path created = folder.resolve(written);
                    assertTrue(Files.isRegularFile(created, LinkOption.NOFOLLOW_LINKS), context);
                    assertEquals(
                            PosixFilePermissions.fromString("rw-------"),
                            Files.getPosixFilePermissions(created, LinkOption.NOFOLLOW_LINKS),
                            context);
                    assertEquals(
                            315532800000L,
                            Files.getLastModifiedTime(created, LinkOption.NOFOLLOW_LINKS)
                                    .toMillis(),
                            context);
                }
                boolean recovery = after.containsKey(ReportReviewFiles.RECOVERY_NAME);
                boolean shared =
                        after.containsKey(ReportReviewFiles.SHARE_NAME)
                                || after.containsKey(ReportReviewFiles.PDF_NAME)
                                || after.containsKey(ReportReviewFiles.DRAFT_NAME);
                if (recovery && shared) {
                    boolean mixedBefore =
                            before.containsKey(ReportReviewFiles.RECOVERY_NAME)
                                    && (before.containsKey(ReportReviewFiles.SHARE_NAME)
                                            || before.containsKey(ReportReviewFiles.PDF_NAME)
                                            || before.containsKey(ReportReviewFiles.DRAFT_NAME));
                    assertTrue(mixedBefore || written == null, context + " mixed folder");
                }
            }
        }
        assertEquals("outside the folder", Files.readString(secret));
    }

    /** Each entry of a folder tree, with its kind and a digest of a regular file's bytes. */
    private static Map<String, String> snapshot(Path folder) throws Exception {
        var result = new TreeMap<String, String>();
        try (var paths = Files.walk(folder)) {
            for (Path path : (Iterable<Path>) paths::iterator) {
                if (path.equals(folder)) {
                    continue;
                }
                String key = folder.relativize(path).toString();
                if (Files.isSymbolicLink(path)) {
                    result.put(key, "link " + Files.readSymbolicLink(path));
                } else if (Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)) {
                    result.put(key, "folder");
                } else {
                    byte[] digest =
                            MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(path));
                    result.put(key, "file " + HexFormat.of().formatHex(digest));
                }
            }
        }
        return result;
    }

    @Test
    void oversizedOrCompressedMembersAreRefusedWithoutInflating() throws Exception {
        Path file = root.resolve("bomb.zip");
        Files.write(file, deflated("", "report.json", true));
        assertTimeoutPreemptively(
                Duration.ofSeconds(5),
                () -> assertThrows(IOException.class, () -> ReportReviewFiles.readText(file)));
        // A stored member that claims more than the limit, and a file over the limit.
        byte[] stored = archive("x", "report.json");
        ByteBuffer.wrap(stored)
                .order(ByteOrder.LITTLE_ENDIAN)
                .putInt(ZipEntry.LOCSIZ, ReportRecovery.MAX_TEXT_BYTES + 1)
                .putInt(ZipEntry.LOCLEN, ReportRecovery.MAX_TEXT_BYTES + 1);
        Files.write(file, stored);
        assertThrows(IOException.class, () -> ReportReviewFiles.readText(file));
        Files.write(file, new byte[ReportRecovery.MAX_TEXT_BYTES + 8193]);
        assertThrows(IOException.class, () -> ReportReviewFiles.readText(file));
    }
}
