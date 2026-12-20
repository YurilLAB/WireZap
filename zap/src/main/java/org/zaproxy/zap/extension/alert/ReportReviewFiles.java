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

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserDefinedFileAttributeView;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Base64;
import java.util.EnumSet;
import java.util.Locale;
import java.util.StringJoiner;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import org.parosproxy.paros.Constant;

/** File boundary between inert review text, recipient copies, and private encrypted originals. */
final class ReportReviewFiles {
    static final int MAX_TEXT_BYTES = ReportRecovery.MAX_TEXT_BYTES;
    static final String SHARE_NAME = "wirezap-reviewed-report.txt";
    static final String PDF_NAME = "wirezap-reviewed-report.pdf";
    static final String DRAFT_NAME = "wirezap-report-draft.eml";
    static final String RECOVERY_NAME = "wirezap-private-recovery.wzr";
    private static final String STAGING_NAME = ".wirezap-review.pending";
    private static final String BOUNDARY = "wirezap-reviewed-attachment";
    private static final FileTime NEUTRAL_TIME = FileTime.fromMillis(315532800000L);

    private ReportReviewFiles() {}

    static String readText(Path file) throws IOException {
        String name = file.getFileName().toString().toLowerCase(Locale.ROOT);
        byte[] bytes;
        if (name.endsWith(".zip")) {
            bytes = readReportMember(file);
        } else if (name.endsWith(".txt") || name.endsWith(".json")) {
            bytes = readFile(file, ReportRecovery.MAX_TEXT_BYTES);
        } else {
            throw new IOException("Choose a text report, JSON report or WireZap recipient ZIP.");
        }
        try {
            String text =
                    StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
            if (text.startsWith("\uFEFF")) {
                text = text.substring(1);
            }
            text = text.replace("\r\n", "\n").replace('\r', '\n');
            if (text.codePoints().anyMatch(ReportReviewFiles::unsupportedControl)) {
                throw new IOException("Report contains unsupported display controls.");
            }
            return text;
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    private static boolean unsupportedControl(int c) {
        return (Character.isISOControl(c) && c != '\n' && c != '\t')
                || c == 0x061C
                || c == 0x200E
                || c == 0x200F
                || (c >= 0x202A && c <= 0x202E)
                || (c >= 0x2066 && c <= 0x206F)
                || c == 0xFEFF
                // Tag characters are invisible, yet a run of them can spell out hidden text.
                || (c >= 0xE0000 && c <= 0xE007F);
    }

    private static byte[] readReportMember(Path file) throws IOException {
        byte[] raw = readFile(file, ReportRecovery.MAX_TEXT_BYTES + 8192);
        // Decode one bounded snapshot. Opening a second time by pathname would allow substitution.
        try (var zip = new ZipInputStream(new ByteArrayInputStream(raw), StandardCharsets.UTF_8)) {
            ZipEntry entry = zip.getNextEntry();
            if (entry == null
                    || !("report.json".equals(entry.getName())
                            || "finding.txt".equals(entry.getName()))
                    || entry.getMethod() != ZipEntry.STORED
                    || entry.getSize() < 0
                    || entry.getSize() > ReportRecovery.MAX_TEXT_BYTES
                    || !hasRecipientDirectory(raw, entry)) {
                throw new IOException("Unsupported or damaged WireZap recipient archive.");
            }
            // ZipInputStream checks the actual data against the local header's length and CRC.
            byte[] bytes = boundedRead(zip, ReportRecovery.MAX_TEXT_BYTES);
            if (bytes.length != entry.getSize() || zip.getNextEntry() != null) {
                Arrays.fill(bytes, (byte) 0);
                throw new IOException("Damaged report archive.");
            }
            return bytes;
        } catch (IllegalArgumentException e) {
            // ZipInputStream reports a malformed UTF-8 member name as an unchecked exception.
            throw new IOException("Invalid report archive.");
        } finally {
            Arrays.fill(raw, (byte) 0);
        }
    }

    /**
     * WireZap writes one stored entry and no ZIP extras or comments. ZipInputStream by itself also
     * accepts a local member from a truncated archive with no central directory.
     */
    private static boolean hasRecipientDirectory(byte[] raw, ZipEntry entry) {
        byte[] name = entry.getName().getBytes(StandardCharsets.US_ASCII);
        int centralSize = ZipEntry.CENHDR + name.length;
        int end = raw.length - ZipEntry.ENDHDR;
        int central = end - centralSize;
        if (central != ZipEntry.LOCHDR + name.length + entry.getSize()) {
            return false;
        }
        ByteBuffer fields = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);
        return fields.getInt(end) == ZipEntry.ENDSIG
                && fields.getInt(end + 4) == 0 // single disk
                && fields.getShort(end + ZipEntry.ENDSUB) == 1
                && fields.getShort(end + ZipEntry.ENDTOT) == 1
                && fields.getInt(end + ZipEntry.ENDSIZ) == centralSize
                && fields.getInt(end + ZipEntry.ENDOFF) == central
                && fields.getShort(end + ZipEntry.ENDCOM) == 0
                && fields.getInt(central) == ZipEntry.CENSIG
                && fields.getShort(central + ZipEntry.CENHOW) == ZipEntry.STORED
                && fields.getInt(central + ZipEntry.CENSIZ) == entry.getSize()
                && fields.getInt(central + ZipEntry.CENLEN) == entry.getSize()
                && Integer.toUnsignedLong(fields.getInt(central + ZipEntry.CENCRC))
                        == entry.getCrc()
                && fields.getShort(central + ZipEntry.CENNAM) == name.length
                && fields.getShort(central + ZipEntry.CENEXT) == 0
                && fields.getShort(central + ZipEntry.CENCOM) == 0
                && fields.getInt(central + ZipEntry.CENOFF) == 0
                && Arrays.equals(raw, central + ZipEntry.CENHDR, end, name, 0, name.length);
    }

    private static void checkFile(Path file, int limit) throws IOException {
        BasicFileAttributes attrs =
                Files.readAttributes(file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!attrs.isRegularFile() || attrs.size() > limit) {
            throw new IOException("Unsupported report file or size.");
        }
    }

    private static byte[] readFile(Path file, int limit) throws IOException {
        checkFile(file, limit);
        try (InputStream stream = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
            return boundedRead(stream, limit);
        }
    }

    private static byte[] boundedRead(InputStream stream, int limit) throws IOException {
        byte[] bytes = stream.readNBytes(limit + 1);
        if (bytes.length > limit) {
            Arrays.fill(bytes, (byte) 0);
            throw new IOException("Report exceeds the size limit.");
        }
        return bytes;
    }

    static String readRecovery(Path file, char[] password)
            throws IOException, GeneralSecurityException {
        byte[] envelope = readFile(file, ReportRecovery.MAX_FILE_BYTES);
        try {
            return ReportRecovery.open(envelope, password);
        } finally {
            Arrays.fill(envelope, (byte) 0);
        }
    }

    static void writeRecovery(Path directory, String original, char[] password)
            throws IOException, GeneralSecurityException {
        byte[] envelope = ReportRecovery.seal(original, password);
        try {
            publish(directory, RECOVERY_NAME, envelope);
        } finally {
            Arrays.fill(envelope, (byte) 0);
        }
    }

    static void writeShare(Path directory, String visibleText) throws IOException {
        byte[] bytes = visibleText.getBytes(StandardCharsets.UTF_8);
        try {
            if (bytes.length > ReportRecovery.MAX_TEXT_BYTES) {
                throw new IOException("Report exceeds the size limit.");
            }
            publish(directory, SHARE_NAME, bytes);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    record SavedReport(Path path, boolean imageOnly) {}

    /** The translated wording of an email draft. Only the attachment carries report data. */
    record DraftText(String subject, String body) {
        DraftText {
            subject = singleLine(subject);
            body = singleLine(body);
            if (subject.isEmpty() || body.isEmpty()) {
                throw new IllegalArgumentException("The draft subject and body are required.");
            }
        }

        static DraftText fromMessages() {
            return new DraftText(
                    Constant.messages.getString("wirezap.reportreview.draftsubject"),
                    Constant.messages.getString("wirezap.reportreview.draftbody"));
        }

        private static String singleLine(String value) {
            // A translation cannot add headers or MIME parts with line breaks or controls.
            return value.replaceAll("[\\p{Cc}\\p{Zl}\\p{Zp}]+", " ").strip();
        }
    }

    static Path savePdf(Path directory, String visibleText) throws IOException {
        return savePdfForSharing(directory, visibleText, null).path();
    }

    static Path saveEmailDraft(Path directory, String visibleText, DraftText text)
            throws IOException {
        return savePdfForSharing(directory, visibleText, text).path();
    }

    /** Saves the reviewed PDF, or an unsent draft that attaches it when {@code draft} is set. */
    static SavedReport savePdfForSharing(Path directory, String visibleText, DraftText draft)
            throws IOException {
        var pdf = ReportReviewPdf.renderWithLayout(visibleText);
        Path path =
                draft != null
                        ? publish(directory, DRAFT_NAME, emailDraft(pdf.bytes(), draft))
                        : publish(directory, PDF_NAME, pdf.bytes());
        return new SavedReport(path, pdf.imageOnly());
    }

    private static byte[] emailDraft(byte[] pdf, DraftText text) {
        // Headers and filenames are fixed apart from the translated subject and body.
        String boundary = BOUNDARY;
        String headers =
                "X-Unsent: 1\r\nSubject: "
                        + headerText(text.subject())
                        + "\r\nMIME-Version: 1.0\r\n"
                        + "Content-Type: multipart/mixed; boundary=\""
                        + boundary
                        + "\"\r\n\r\n"
                        + "--"
                        + boundary
                        + "\r\n"
                        + textPart(text.body())
                        + "--"
                        + boundary
                        + "\r\nContent-Type: application/pdf\r\n"
                        + "Content-Disposition: attachment; filename=\""
                        + PDF_NAME
                        + "\"\r\n"
                        + "Content-Transfer-Encoding: base64\r\n\r\n";
        byte[] prefix = headers.getBytes(StandardCharsets.US_ASCII);
        byte[] encoded = Base64.getMimeEncoder().encode(pdf);
        byte[] footer = ("\r\n--" + boundary + "--\r\n").getBytes(StandardCharsets.US_ASCII);
        return ByteBuffer.allocate(prefix.length + encoded.length + footer.length)
                .put(prefix)
                .put(encoded)
                .put(footer)
                .array();
    }

    private static boolean plainAscii(String value, int maxLength) {
        return value.length() <= maxLength
                && value.chars().allMatch(c -> c >= 0x20 && c <= 0x7e)
                && !value.contains("=?");
    }

    /** Keeps an ASCII subject readable and encodes any other as RFC 2047 UTF-8 words. */
    static String headerText(String value) {
        // "Subject: " plus the text stays within the recommended 78-character line.
        if (plainAscii(value, 69)) {
            return value;
        }
        var words = new StringJoiner("\r\n ");
        var chunk = new StringBuilder();
        int size = 0;
        for (int i = 0; i < value.length(); ) {
            int point = value.codePointAt(i);
            int bytes = point < 0x80 ? 1 : point < 0x800 ? 2 : point < 0x10000 ? 3 : 4;
            // 42 bytes encode to 56 Base64 characters, so "Subject: " and the first 68-character
            // word fit in 78 characters, as does each folded word.
            if (size + bytes > 42) {
                words.add(encodedWord(chunk));
                chunk.setLength(0);
                size = 0;
            }
            chunk.appendCodePoint(point);
            size += bytes;
            i += Character.charCount(point);
        }
        words.add(encodedWord(chunk));
        return words.toString();
    }

    private static String encodedWord(CharSequence text) {
        return "=?UTF-8?B?"
                + Base64.getEncoder()
                        .encodeToString(text.toString().getBytes(StandardCharsets.UTF_8))
                + "?=";
    }

    private static String textPart(String body) {
        // Base64 also keeps a body that contains the boundary from closing a MIME part.
        if (plainAscii(body, 998) && !body.contains(BOUNDARY)) {
            return "Content-Type: text/plain; charset=us-ascii\r\n\r\n" + body + "\r\n";
        }
        return "Content-Type: text/plain; charset=utf-8\r\n"
                + "Content-Transfer-Encoding: base64\r\n\r\n"
                + Base64.getMimeEncoder().encodeToString(body.getBytes(StandardCharsets.UTF_8))
                + "\r\n";
    }

    static void writeSummary(Path directory, String text) throws IOException {
        publish(directory, RedactedAlertSummary.FILE_NAME, text.getBytes(StandardCharsets.UTF_8));
    }

    private static Path publish(Path directory, String name, byte[] bytes) throws IOException {
        boolean review = !name.equals(RedactedAlertSummary.FILE_NAME);
        Path target = directory.resolve(name);
        if (!Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Choose an existing directory.");
        }
        FileAttribute<?>[] attributes =
                Files.getFileStore(directory)
                                .supportsFileAttributeView(PosixFileAttributeView.class)
                        ? new FileAttribute<?>[] {
                            PosixFilePermissions.asFileAttribute(
                                    PosixFilePermissions.fromString("rw-------"))
                        }
                        : new FileAttribute<?>[0];
        // Public and recovery exports contend for the same staging name so concurrent processes
        // cannot both pass the directory separation check. Only its creator may clean it up.
        Path temporary =
                directory.resolve(review ? STAGING_NAME : ".wirezap-" + UUID.randomUUID() + ".tmp");
        FileChannel channel;
        try {
            channel =
                    FileChannel.open(
                            temporary,
                            EnumSet.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE),
                            attributes);
        } catch (FileAlreadyExistsException e) {
            if (review) {
                throw new ExportPendingException(e);
            }
            throw e;
        }
        try {
            try (channel) {
                if (name.equals(RECOVERY_NAME)) {
                    requireAbsent(directory.resolve(SHARE_NAME));
                    requireAbsent(directory.resolve(PDF_NAME));
                    requireAbsent(directory.resolve(DRAFT_NAME));
                } else if (review) {
                    requireAbsent(directory.resolve(RECOVERY_NAME));
                }
                // Copying or emailing the same reviewed snapshot after saving it is common.
                // Reuse only byte-identical regular files. An older report must never be handed
                // off.
                if ((name.equals(PDF_NAME) || name.equals(DRAFT_NAME))
                        && Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
                    if (matchesFile(target, bytes)) {
                        return target;
                    }
                    throw new FileAlreadyExistsException(name);
                }
                ByteBuffer buffer = ByteBuffer.wrap(bytes);
                while (buffer.hasRemaining()) {
                    channel.write(buffer);
                }
                channel.force(true);
            }
            Files.getFileAttributeView(
                            temporary, BasicFileAttributeView.class, LinkOption.NOFOLLOW_LINKS)
                    .setTimes(NEUTRAL_TIME, NEUTRAL_TIME, null);
            Files.createLink(target, temporary);
            return target;
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    private static boolean matchesFile(Path target, byte[] expected) throws IOException {
        BasicFileAttributes attrs =
                Files.readAttributes(target, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!attrs.isRegularFile()
                || attrs.size() != expected.length
                || !NEUTRAL_TIME.equals(attrs.lastModifiedTime())) {
            return false;
        }
        if (!hasNoAttachedMetadata(target)) {
            return false;
        }
        try (var input = Files.newInputStream(target, LinkOption.NOFOLLOW_LINKS)) {
            byte[] block = new byte[8192];
            for (int offset = 0; offset < expected.length; ) {
                int count = input.read(block, 0, Math.min(block.length, expected.length - offset));
                if (count < 0
                        || !Arrays.equals(block, 0, count, expected, offset, offset + count)) {
                    return false;
                }
                offset += count;
            }
            return input.read() == -1;
        }
    }

    private static boolean hasNoAttachedMetadata(Path target) throws IOException {
        if (target.getFileSystem() != FileSystems.getDefault()) {
            return false;
        }
        if (System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("mac")) {
            // macOS is unsupported. The JDK's user view can omit Finder attributes and the
            // resource fork, so an existing file there is never treated as free of metadata.
            return false;
        }
        var view =
                Files.getFileAttributeView(
                        target, UserDefinedFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        return view != null
                && Files.getFileStore(target)
                        .supportsFileAttributeView(UserDefinedFileAttributeView.class)
                && view.list().isEmpty();
    }

    private static void requireAbsent(Path path) throws IOException {
        try {
            Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        } catch (NoSuchFileException e) {
            return;
        }
        throw new MixedFoldersException();
    }

    static final class MixedFoldersException extends IOException {
        private static final long serialVersionUID = 1L;
    }

    static final class ExportPendingException extends IOException {
        private static final long serialVersionUID = 1L;

        private ExportPendingException(FileAlreadyExistsException cause) {
            super(cause);
        }
    }
}
