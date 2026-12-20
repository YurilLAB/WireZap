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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Random;
import java.util.Set;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.cos.COSName;
import org.apache.pdfbox.cos.COSStream;
import org.apache.pdfbox.text.PDFTextStripper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Seeded tests of the shareable PDF and email draft: after a secret and its other forms are
 * redacted, neither file holds the secret, the PDF holds only the reviewed text, and neither file
 * names the author, computer, folder or time. Each case renders a PDF, so the default count is
 * small. See {@link ReportFuzz} for a longer campaign.
 */
class ReportExportFuzzUnitTest {

    private static final Set<String> DRAFT_HEADERS =
            Set.of("x-unsent", "subject", "mime-version", "content-type");

    // Words the bundled typeface covers, so the PDF keeps a text layer on every platform.
    private static final String[] WORDS = {
        "Report", "alert", "Résumé", "Ωμέγα", "Москва", "€7.50", "(abc)", "/api", "id=5", "\t",
        "\n", "  ", "naïve", "Straße", "[x]", "<b>", "50%", "a&b", "\"q\""
    };

    @TempDir Path root;

    @Test
    void redactedSecretsStayOutOfThePdfAndTheDraft() throws Exception {
        long seed = ReportFuzz.seed(2_718);
        Random random = new Random(seed);
        int iterations = ReportFuzz.slowIterations(6);
        List<String> identifying = identifyingStrings();
        for (int run = 0; run < iterations; run++) {
            String secret = secret(random);
            String source = report(random, secret);
            int at = source.indexOf(secret);
            var found = ReportTextRedaction.occurrences(source, at, at + secret.length());
            String visible = ReportTextRedaction.redact(source, found.allForms());
            String context = "seed " + seed + " run " + run + ": " + secret;
            assertEquals(0, ReportTextForms.find(visible, secret).length, context);

            Path folder = Files.createDirectory(root.resolve("run-" + run));
            var saved = ReportReviewFiles.savePdfForSharing(folder, visible, null);
            assertFalse(saved.imageOnly(), context);
            byte[] pdf = Files.readAllBytes(saved.path());
            assertArrayEquals(pdf, ReportReviewPdf.render(visible), context + " not repeatable");
            String expanded = expandStreams(pdf);
            try (var document = Loader.loadPDF(pdf)) {
                String text = new PDFTextStripper().getText(document);
                assertEquals(visible.replaceAll("\\s", ""), text.replaceAll("\\s", ""), context);
                assertEquals(0, ReportTextForms.find(text, secret).length, context);
                assertNull(document.getDocument().getTrailer().getItem(COSName.INFO), context);
                assertNull(document.getDocumentCatalog().getMetadata(), context);
                assertNull(document.getDocumentCatalog().getNames(), context);
                assertNull(document.getDocumentCatalog().getOpenAction(), context);
            }
            for (String name :
                    new String[] {
                        "/Info", "/Metadata", "/CreationDate", "/ModDate", "/Producer", "/Creator",
                        "/Author", "/Title", "/JavaScript", "/EmbeddedFile", "/URI", "<x:xmpmeta"
                    }) {
                assertFalse(expanded.contains(name), context + " " + name);
            }
            assertFalse(expanded.contains(secret), context);
            for (String value : identifying) {
                assertFalse(expanded.contains(value), context + " names " + value);
            }

            var draft =
                    ReportReviewFiles.savePdfForSharing(
                            folder,
                            visible,
                            new ReportReviewFiles.DraftText(subject(random), "Attached."));
            checkDraft(Files.readAllBytes(draft.path()), pdf, secret, identifying, context);
        }
    }

    private static void checkDraft(
            byte[] raw, byte[] pdf, String secret, List<String> identifying, String context) {
        for (byte value : raw) {
            assertTrue(value >= 0, context + " draft is not 7-bit");
        }
        String message = new String(raw, StandardCharsets.US_ASCII);
        String headers = message.substring(0, message.indexOf("\r\n\r\n"));
        for (String line : headers.split("\r\n")) {
            assertTrue(line.length() <= 78, context + " " + line);
            if (!line.startsWith(" ")) {
                String name = line.substring(0, line.indexOf(':')).toLowerCase(Locale.ROOT);
                assertTrue(DRAFT_HEADERS.contains(name), context + " header " + name);
            }
        }
        // One text part and one attachment, which is the PDF byte for byte.
        String marker = "Content-Transfer-Encoding: base64\r\n\r\n";
        int start = message.lastIndexOf(marker) + marker.length();
        String attachment = message.substring(start, message.lastIndexOf("\r\n--"));
        assertArrayEquals(pdf, Base64.getMimeDecoder().decode(attachment), context);
        assertEquals(3, message.lines().filter(line -> line.startsWith("--wirezap-")).count());
        assertFalse(message.contains(secret), context);
        for (String value : identifying) {
            assertFalse(message.contains(value), context + " names " + value);
        }
    }

    /** The PDF with every stream decoded, to search for metadata and text. */
    private static String expandStreams(byte[] pdf) throws Exception {
        var out = new ByteArrayOutputStream();
        out.writeBytes(pdf);
        try (var document = Loader.loadPDF(pdf)) {
            for (var object : document.getDocument().getXrefTable().keySet()) {
                var base = document.getDocument().getObjectFromPool(object).getObject();
                if (base instanceof COSStream stream) {
                    try (var input = stream.createInputStream()) {
                        out.writeBytes(input.readAllBytes());
                    }
                }
            }
        }
        return out.toString(StandardCharsets.ISO_8859_1);
    }

    /** Values that would identify the person, computer or folder behind an export. */
    private List<String> identifyingStrings() throws Exception {
        var values = new ArrayList<String>();
        values.add(root.toString());
        values.add(System.getProperty("user.home"));
        String user = System.getProperty("user.name");
        if (user != null && user.length() > 3) {
            values.add(user);
        }
        String host = InetAddress.getLocalHost().getHostName();
        if (host != null && host.length() > 3 && !host.equals("localhost")) {
            values.add(host);
        }
        return values;
    }

    private static String secret(Random random) {
        String alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
        var result = new StringBuilder("k");
        for (int i = 6 + random.nextInt(10); i > 0; i--) {
            result.append(alphabet.charAt(random.nextInt(alphabet.length())));
        }
        return result.append(random.nextInt(10)).toString();
    }

    /** A report with the secret once as typed and in other forms between ordinary words. */
    private static String report(Random random, String secret) {
        var forms =
                List.of(
                        secret,
                        secret.toUpperCase(Locale.ROOT),
                        ReportTextFormsFuzzUnitTest.percent(secret, random, true),
                        ReportTextFormsFuzzUnitTest.json(secret, random),
                        ReportTextFormsFuzzUnitTest.html(secret, random),
                        Base64.getEncoder()
                                .encodeToString(("u:" + secret).getBytes(StandardCharsets.UTF_8)),
                        secret.substring(0, 4) + "\n" + secret.substring(4));
        var text = new StringBuilder();
        for (int n = 4 + random.nextInt(30); n > 0; n--) {
            text.append(WORDS[random.nextInt(WORDS.length)]).append(' ');
            if (random.nextInt(4) == 0) {
                text.append(forms.get(random.nextInt(forms.size()))).append(' ');
            }
        }
        return secret + " " + text;
    }

    private static String subject(Random random) {
        String[] parts = {"Rapport", "審査", "\r\nBcc: x@example.invalid", "\u2028", "é", "?", "=?"};
        var result = new StringBuilder("Report ");
        for (int n = random.nextInt(8); n > 0; n--) {
            result.append(parts[random.nextInt(parts.length)]);
        }
        return result.toString();
    }
}
