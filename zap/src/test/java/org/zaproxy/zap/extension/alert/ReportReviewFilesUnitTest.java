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
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.UserDefinedFileAttributeView;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.utils.I18N;

class ReportReviewFilesUnitTest {
    private static final ReportReviewFiles.DraftText ENGLISH =
            new ReportReviewFiles.DraftText("Reviewed report", "The reviewed report is attached.");

    @TempDir Path root;

    @Test
    void textIsInertAndOnlyLineEndingsAndInitialBomAreNormalized() throws Exception {
        Path file = root.resolve("snapshot.JSON");
        Files.writeString(file, "\uFEFF<html>example</html>\r\n\tשלום 👩‍💻\rnext");
        assertEquals("<html>example</html>\n\tשלום 👩‍💻\nnext", ReportReviewFiles.readText(file));
        for (char control : new char[] {0, 27, '\u202e', '\u2066'}) {
            Files.writeString(file, "before" + control + "after");
            assertThrows(IOException.class, () -> ReportReviewFiles.readText(file));
        }
        // Tag characters are invisible but can spell out hidden text, such as a secret.
        for (int tag : new int[] {0xE0001, 0xE0020, 0xE0073, 0xE007F}) {
            Files.writeString(file, "before" + Character.toString(tag) + "after");
            assertThrows(IOException.class, () -> ReportReviewFiles.readText(file));
        }
        // Other invisible characters hide no text and stay, for the text export's sake.
        Files.writeString(file, "a\u200Bb\u00ADc\u2060d");
        assertEquals("a\u200Bb\u00ADc\u2060d", ReportReviewFiles.readText(file));
        Files.write(file, new byte[] {(byte) 0xC0, (byte) 0xAF});
        assertThrows(IOException.class, () -> ReportReviewFiles.readText(file));
        Files.write(file, new byte[ReportReviewFiles.MAX_TEXT_BYTES + 1]);
        assertThrows(IOException.class, () -> ReportReviewFiles.readText(file));
    }

    private byte[] archive(String... names) throws IOException {
        byte[] content = "public report".getBytes(StandardCharsets.UTF_8);
        CRC32 crc = new CRC32();
        crc.update(content);
        var bytes = new ByteArrayOutputStream();
        try (var out = new ZipOutputStream(bytes)) {
            for (String name : names) {
                ZipEntry entry = new ZipEntry(name);
                entry.setMethod(ZipEntry.STORED);
                entry.setTimeLocal(java.time.LocalDateTime.of(2000, 1, 1, 0, 0));
                entry.setSize(content.length);
                entry.setCrc(crc.getValue());
                out.putNextEntry(entry);
                out.write(content);
                out.closeEntry();
            }
        }
        return bytes.toByteArray();
    }

    @Test
    void opensExactlyOneRecipientMemberWithoutExtraction() throws Exception {
        Path file = root.resolve("external.zip");
        for (String member : List.of("report.json", "finding.txt")) {
            Files.write(file, archive(member));
            assertEquals("public report", ReportReviewFiles.readText(file));
        }
        for (byte[] bad :
                List.of(
                        archive("../finding.txt"),
                        archive("report.json", "finding.txt"),
                        archive("private.json"),
                        archive())) {
            Files.write(file, bad);
            assertThrows(IOException.class, () -> ReportReviewFiles.readText(file));
        }
        byte[] raw = archive("report.json");
        byte[] invalidName = raw.clone();
        invalidName[ZipEntry.LOCHDR] = (byte) 0xff;
        Files.write(file, invalidName);
        assertThrows(IOException.class, () -> ReportReviewFiles.readText(file));
        int data = ZipEntry.LOCHDR + "report.json".length();
        int central = data + "public report".length();
        for (int index :
                new int[] {
                    0,
                    data,
                    central,
                    central + ZipEntry.CENNAM,
                    central + ZipEntry.CENHDR,
                    raw.length - ZipEntry.ENDHDR,
                    raw.length - 1
                }) {
            byte[] corrupt = raw.clone();
            corrupt[index] ^= 1;
            Files.write(file, corrupt);
            assertThrows(IOException.class, () -> ReportReviewFiles.readText(file));
        }
        for (int i = 0; i < raw.length; i++) {
            Files.write(file, Arrays.copyOf(raw, i));
            assertThrows(IOException.class, () -> ReportReviewFiles.readText(file));
        }
        try (var files = Files.list(root)) {
            assertEquals(List.of(file), files.toList());
        }
    }

    @Test
    void aSavedPdfCanBeCopiedAndAttachedOnlyWithTheReviewedBytes() throws Exception {
        String visible = "Public report [REDACTED]\nBcc: private@example.invalid";
        Path pdf = ReportReviewFiles.savePdf(root, visible);
        byte[] expected = Files.readAllBytes(pdf);
        assertEquals(pdf, ReportReviewFiles.savePdf(root, visible));
        Path draft = ReportReviewFiles.saveEmailDraft(root, visible, ENGLISH);
        assertEquals(draft, ReportReviewFiles.saveEmailDraft(root, visible, ENGLISH));
        String message = Files.readString(draft, StandardCharsets.US_ASCII);
        assertFalse(message.contains("private@example.invalid"));
        assertFalse(message.contains(root.toString()));
        String marker = "Content-Transfer-Encoding: base64\r\n\r\n";
        String attachment =
                message.substring(
                        message.indexOf(marker) + marker.length(), message.lastIndexOf("\r\n--"));
        assertArrayEquals(expected, Base64.getMimeDecoder().decode(attachment));

        assertThrows(
                FileAlreadyExistsException.class,
                () -> ReportReviewFiles.saveEmailDraft(root, "Changed", ENGLISH));
        assertThrows(
                FileAlreadyExistsException.class, () -> ReportReviewFiles.savePdf(root, "Changed"));
        assertArrayEquals(expected, Files.readAllBytes(pdf));
        byte[] modified = expected.clone();
        modified[modified.length / 2] ^= 1;
        FileTime originalTime = Files.getLastModifiedTime(pdf);
        Files.write(pdf, modified);
        Files.setLastModifiedTime(pdf, originalTime);
        assertThrows(IOException.class, () -> ReportReviewFiles.savePdf(root, visible));
        assertArrayEquals(modified, Files.readAllBytes(pdf));
    }

    @Test
    void englishMessagesMatchTheRecipientCheckWording() {
        var previous = Constant.messages;
        try {
            Constant.messages = new I18N(Locale.ENGLISH);
            assertEquals(ENGLISH, ReportReviewFiles.DraftText.fromMessages());
        } finally {
            Constant.messages = previous;
        }
    }

    @Test
    void englishDraftKeepsItsPlainAsciiSubjectAndBody() throws Exception {
        Path draft = ReportReviewFiles.saveEmailDraft(root, "Public report", ENGLISH);
        String message = Files.readString(draft, StandardCharsets.US_ASCII);
        assertTrue(
                message.startsWith(
                        "X-Unsent: 1\r\nSubject: Reviewed report\r\nMIME-Version: 1.0\r\n"
                                + "Content-Type: multipart/mixed;"
                                + " boundary=\"wirezap-reviewed-attachment\"\r\n\r\n"
                                + "--wirezap-reviewed-attachment\r\n"
                                + "Content-Type: text/plain; charset=us-ascii\r\n\r\n"
                                + "The reviewed report is attached.\r\n"
                                + "--wirezap-reviewed-attachment\r\n"
                                + "Content-Type: application/pdf\r\n"),
                message);
    }

    @Test
    void translatedDraftEncodesItsSubjectAndBodyAsUtf8() throws Exception {
        String subject = "Rapport relu — 審查報告 ✅ " + "é".repeat(40);
        String body = "Le rapport relu est joint. Ελέγξτε το συνημμένο.";
        Path draft =
                ReportReviewFiles.saveEmailDraft(
                        root, "Public report", new ReportReviewFiles.DraftText(subject, body));
        byte[] raw = Files.readAllBytes(draft);
        for (byte value : raw) {
            assertTrue(value >= 0, "The draft must be 7-bit ASCII");
        }
        String message = new String(raw, StandardCharsets.US_ASCII);
        String headers = message.substring(0, message.indexOf("\r\n\r\n"));
        for (String line : headers.split("\r\n")) {
            assertTrue(line.length() <= 78, line);
        }
        String folded =
                headers.substring(headers.indexOf("Subject: ") + 9, headers.indexOf("\r\nMIME-"));
        var decoded = new StringBuilder();
        for (String word : folded.split("\r\n ")) {
            assertTrue(word.length() <= 75, word);
            assertTrue(word.startsWith("=?UTF-8?B?") && word.endsWith("?="), word);
            decoded.append(
                    new String(
                            Base64.getDecoder().decode(word.substring(10, word.length() - 2)),
                            StandardCharsets.UTF_8));
        }
        assertEquals(subject, decoded.toString());
        String marker =
                "Content-Type: text/plain; charset=utf-8\r\n"
                        + "Content-Transfer-Encoding: base64\r\n\r\n";
        int start = message.indexOf(marker) + marker.length();
        String encodedBody = message.substring(start, message.indexOf("\r\n--", start));
        assertEquals(
                body,
                new String(Base64.getMimeDecoder().decode(encodedBody), StandardCharsets.UTF_8));
    }

    @Test
    void draftTextCannotAddHeadersOrPartsAndMustNotBeBlank() throws Exception {
        var text =
                new ReportReviewFiles.DraftText(
                        "Report\r\nBcc: someone@example.invalid",
                        "--wirezap-reviewed-attachment--\r\nAttached.\u2028Done");
        assertEquals("Report Bcc: someone@example.invalid", text.subject());
        assertEquals("--wirezap-reviewed-attachment-- Attached. Done", text.body());
        String message =
                Files.readString(
                        ReportReviewFiles.saveEmailDraft(root, "Public report", text),
                        StandardCharsets.US_ASCII);
        assertFalse(message.contains("\r\nBcc:"));
        // Only the draft's own delimiters start a line: two parts and the closing delimiter.
        assertEquals(
                3,
                message.lines().filter(line -> line.startsWith("--wirezap-reviewed-")).count(),
                message);
        assertTrue(message.contains("charset=utf-8\r\nContent-Transfer-Encoding: base64"));
        assertThrows(
                IllegalArgumentException.class,
                () -> new ReportReviewFiles.DraftText(" \r\n", "Attached."));
        assertThrows(
                IllegalArgumentException.class,
                () -> new ReportReviewFiles.DraftText("Report", "\t"));
    }

    @Test
    void pdfAndDraftDestinationsAreIncompatibleWithRecoveryInEitherOrder() throws Exception {
        Path privateFolder = Files.createDirectory(root.resolve("private"));
        Files.writeString(privateFolder.resolve(ReportReviewFiles.RECOVERY_NAME), "private");
        assertThrows(
                ReportReviewFiles.MixedFoldersException.class,
                () -> ReportReviewFiles.savePdf(privateFolder, "report"));
        assertThrows(
                ReportReviewFiles.MixedFoldersException.class,
                () -> ReportReviewFiles.saveEmailDraft(privateFolder, "report", ENGLISH));
        assertThrows(
                ReportReviewFiles.MixedFoldersException.class,
                () -> ReportReviewFiles.writeShare(privateFolder, "report"));
        assertEquals(
                "private",
                Files.readString(privateFolder.resolve(ReportReviewFiles.RECOVERY_NAME)));
        for (String name :
                List.of(
                        ReportReviewFiles.SHARE_NAME,
                        ReportReviewFiles.PDF_NAME,
                        ReportReviewFiles.DRAFT_NAME)) {
            Path publicFolder = Files.createDirectory(root.resolve(name + "-folder"));
            Files.writeString(publicFolder.resolve(name), "public");
            assertThrows(
                    ReportReviewFiles.MixedFoldersException.class,
                    () ->
                            ReportReviewFiles.writeRecovery(
                                    publicFolder,
                                    "original",
                                    "unit test passphrase".toCharArray()));
            assertFalse(Files.exists(publicFolder.resolve(ReportReviewFiles.RECOVERY_NAME)));
            assertFalse(Files.exists(publicFolder.resolve(".wirezap-review.pending")));
            assertEquals("public", Files.readString(publicFolder.resolve(name)));
        }
    }

    @Test
    void occupiedStagingFileIsPreservedAndReportedSeparatelyFromAnExistingExport()
            throws Exception {
        Path marker = Files.writeString(root.resolve(".wirezap-review.pending"), "another export");
        assertThrows(
                ReportReviewFiles.ExportPendingException.class,
                () -> ReportReviewFiles.savePdf(root, "Reviewed"));
        assertEquals("another export", Files.readString(marker));
        assertFalse(Files.exists(root.resolve(ReportReviewFiles.PDF_NAME)));
        Files.delete(marker);
        assertTrue(Files.isRegularFile(ReportReviewFiles.savePdf(root, "Reviewed")));
    }

    @Test
    void refusesToReuseAFileWithAnExternalTimestamp() throws Exception {
        Path pdf = ReportReviewFiles.savePdf(root, "Reviewed");
        Files.setLastModifiedTime(pdf, FileTime.fromMillis(1618963200000L));
        assertThrows(IOException.class, () -> ReportReviewFiles.savePdf(root, "Reviewed"));
    }

    @Test
    void refusesToReuseAFileWhenTheProviderCannotVerifyItsAttributes() throws Exception {
        String visible = "public";
        Path original = ReportReviewFiles.savePdf(root, visible);
        byte[] expected = Files.readAllBytes(original);
        try (var archive =
                FileSystems.newFileSystem(root.resolve("test.zip"), Map.of("create", "true"))) {
            Path folder = archive.getPath("/");
            Path old = Files.write(folder.resolve(ReportReviewFiles.PDF_NAME), expected);
            Files.setLastModifiedTime(old, Files.getLastModifiedTime(original));
            assertThrows(
                    FileAlreadyExistsException.class,
                    () -> ReportReviewFiles.savePdf(folder, visible));
            assertArrayEquals(expected, Files.readAllBytes(old));
            assertFalse(Files.exists(folder.resolve(".wirezap-review.pending")));
        }
    }

    @Test
    void refusesToHandOffAFileAnnotatedAfterExport() throws Exception {
        assumeTrue(
                Files.getFileStore(root)
                        .supportsFileAttributeView(UserDefinedFileAttributeView.class));
        Path pdf = ReportReviewFiles.savePdf(root, "Reviewed");
        var attributes = Files.getFileAttributeView(pdf, UserDefinedFileAttributeView.class);
        attributes.write("wirezap-test-note", ByteBuffer.wrap(new byte[] {1}));
        assertThrows(IOException.class, () -> ReportReviewFiles.savePdf(root, "Reviewed"));
        assertTrue(attributes.list().contains("wirezap-test-note"));
    }

    @Test
    void anIdenticalPdfBehindASymlinkCannotBeReused() throws Exception {
        assumeTrue(
                Files.getFileStore(root).supportsFileAttributeView(PosixFileAttributeView.class));
        Path elsewhere = Files.createDirectory(root.resolve("elsewhere"));
        Path original = ReportReviewFiles.savePdf(elsewhere, "Reviewed");
        Path link = Files.createSymbolicLink(root.resolve(ReportReviewFiles.PDF_NAME), original);
        assertThrows(IOException.class, () -> ReportReviewFiles.savePdf(root, "Reviewed"));
        assertTrue(Files.isSymbolicLink(link));
    }

    @Test
    void publicAndPrivatePublishersCannotWinInSameDirectory() throws Exception {
        var pool = Executors.newFixedThreadPool(2);
        var start = new CountDownLatch(1);
        char[] password = "a private test passphrase".toCharArray();
        try {
            Future<Boolean> publicWon =
                    pool.submit(
                            () -> {
                                start.await();
                                try {
                                    ReportReviewFiles.writeShare(root, "public");
                                    return true;
                                } catch (IOException expected) {
                                    return false;
                                }
                            });
            Future<Boolean> privateWon =
                    pool.submit(
                            () -> {
                                start.await();
                                try {
                                    ReportReviewFiles.writeRecovery(
                                            root, "original secret", password);
                                    return true;
                                } catch (IOException expected) {
                                    return false;
                                }
                            });
            start.countDown();
            assertNotEquals(publicWon.get(), privateWon.get());
            try (var files = Files.list(root)) {
                assertEquals(1L, files.count());
            }
        } finally {
            pool.shutdownNow();
            Arrays.fill(password, (char) 0);
        }
    }

    @Test
    void refusesSymlinksAndOccupiedStagingWithoutModifyingEither() throws Exception {
        assumeTrue(
                Files.getFileStore(root).supportsFileAttributeView(PosixFileAttributeView.class));
        Path original = Files.writeString(root.resolve("original.txt"), "private");
        Path linked = Files.createSymbolicLink(root.resolve("read.txt"), original);
        assertThrows(IOException.class, () -> ReportReviewFiles.readText(linked));
        Path pending = Files.createSymbolicLink(root.resolve(".wirezap-review.pending"), original);
        assertThrows(
                ReportReviewFiles.ExportPendingException.class,
                () -> ReportReviewFiles.writeShare(root, "public"));
        assertTrue(Files.isSymbolicLink(pending));
        assertEquals("private", Files.readString(original));
        assertFalse(Files.exists(root.resolve(ReportReviewFiles.SHARE_NAME)));
    }
}
