/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The ZAP Development Team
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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.GraphicsEnvironment;
import java.awt.HeadlessException;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;

/** Native recipient handoff on a disposable runner with a separate OS clipboard reader. */
@EnabledIfEnvironmentVariable(named = "WIREZAP_REPORT_FIXTURE", matches = ".+")
class ReportPlatformHandoffUnitTest {
    private static final String CONTROL = "WireZap synthetic clipboard control";

    @Test
    void shouldExportTheReviewedFixtureAndHandOffOnlyItsPdf() throws Exception {
        Path root = Files.createDirectory(Path.of(System.getenv("WIREZAP_REPORT_FIXTURE")));
        Path folder = Files.createDirectory(root.resolve("Case ü & 1"));
        Path drafts = Files.createDirectory(root.resolve("drafts"));
        String marker = "Private-clipboard-canary";
        String source = "Platform review\nFirst " + marker + "\nCafé and €7.50.\nSecond " + marker;
        int start = source.indexOf(marker);
        String reviewed = ReportTextRedaction.apply(source, start, start + marker.length(), true);
        assertEquals(
                "Platform review\nFirst [REDACTED]\nCafé and €7.50.\nSecond [REDACTED]", reviewed);
        Files.writeString(root.resolve("reviewed.txt"), reviewed);
        Path pdf = ReportReviewFiles.savePdf(folder, reviewed);
        ReportReviewFiles.saveEmailDraft(drafts, reviewed);
        assertEquals(pdf, ReportReviewFiles.savePdf(folder, reviewed));
        assertThrows(IOException.class, () -> ReportReviewFiles.savePdf(folder, source));

        String result = checkClipboard(root, pdf);
        Files.writeString(root.resolve("clipboard.txt"), result + System.lineSeparator());
        System.out.println(result);
    }

    private static String checkClipboard(Path root, Path pdf) throws Exception {
        if (GraphicsEnvironment.isHeadless()) {
            return "Native clipboard untested. Java reported a headless session.";
        }
        try {
            Toolkit.getDefaultToolkit()
                    .getSystemClipboard()
                    .setContents(new StringSelection(CONTROL), null);
        } catch (HeadlessException | IllegalStateException e) {
            return "Native clipboard untested. The control could not acquire the system clipboard ("
                    + e.getClass().getSimpleName()
                    + ").";
        }

        assertEquals(CONTROL, readNativeClipboard(root, false));
        ReportPdfHandoff.copy(pdf);
        String path = readNativeClipboard(root, true);
        assertFalse(path.isEmpty());
        assertTrue(
                Files.isSameFile(pdf, Path.of(path)),
                "The native clipboard returned a different file.");
        return "Native clipboard passed. A separate OS process read exactly the saved PDF file.";
    }

    private static String readNativeClipboard(Path root, boolean file) throws Exception {
        String os = System.getProperty("os.name").toLowerCase(Locale.ROOT);
        List<String> command;
        if (os.startsWith("windows")) {
            String read =
                    file
                            ? "$items = [Windows.Forms.Clipboard]::GetFileDropList(); "
                                    + "if ($items.Count -ne 1) { exit 2 }; [Console]::Write($items[0])"
                            : "[Console]::Write([Windows.Forms.Clipboard]::GetText())";
            command =
                    List.of(
                            "powershell.exe",
                            "-NoLogo",
                            "-NoProfile",
                            "-NonInteractive",
                            "-STA",
                            "-Command",
                            "$ErrorActionPreference = 'Stop'; Add-Type -AssemblyName System.Windows.Forms; "
                                    + "[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false); "
                                    + read);
        } else if (os.startsWith("mac")) {
            String read =
                    file
                            ? "guard let files = NSPasteboard.general.readObjects(forClasses: [NSURL.self], "
                                    + "options: [.urlReadingFileURLsOnly: true]) as? [URL], files.count == 1 "
                                    + "else { exit(2) }; print(files[0].path)"
                            : "print(NSPasteboard.general.string(forType: .string) ?? String())";
            command = List.of("/usr/bin/swift", "-e", "import AppKit\n" + read);
        } else {
            // The fixture is opt-in. An unsupported interactive OS must not count as a pass.
            throw new IOException("No native clipboard reader for this operating system.");
        }
        Path output = root.resolve(file ? "native-file.txt" : "native-control.txt");
        Process reader =
                new ProcessBuilder(command)
                        .redirectOutput(output.toFile())
                        .redirectError(ProcessBuilder.Redirect.INHERIT)
                        .start();
        try {
            assertTrue(
                    reader.waitFor(60, TimeUnit.SECONDS), "The native clipboard reader timed out.");
            assertEquals(
                    0,
                    reader.exitValue(),
                    "The native process could not read the requested clipboard format.");
            return Files.readString(output, StandardCharsets.UTF_8).stripTrailing();
        } finally {
            if (reader.isAlive()) {
                reader.destroyForcibly();
            }
        }
    }
}
