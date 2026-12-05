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
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/** Native recipient handoff on a disposable runner with a separate OS clipboard reader. */
@EnabledIfEnvironmentVariable(named = "WIREZAP_REPORT_FIXTURE", matches = ".+")
class ReportPlatformHandoffUnitTest {
    private static final String CONTROL = "WireZap synthetic clipboard control";

    // Use the native interfaces independently of the Java attribute view used by the product.
    private static final String NATIVE_METADATA =
            """
            import os, pathlib, plistlib, subprocess, sys
            path, kind, action = sys.argv[1:]
            value = b'WireZap synthetic attribute marker'
            if kind == 'Finder tag':
                name = 'com.apple.metadata:_kMDItemUserTags'
                value = plistlib.dumps([value.decode('ascii')], fmt=plistlib.FMT_BINARY)
                if action == 'write':
                    subprocess.run(['/usr/bin/xattr', '-wx', name, value.hex(), path], check=True)
                hex_value = subprocess.check_output(['/usr/bin/xattr', '-px', name, path], text=True)
                actual = bytes.fromhex(hex_value)
            elif kind == 'Linux attribute':
                name = 'user.wirezap-test'
                if action == 'write':
                    os.setxattr(path, name, value)
                actual = os.getxattr(path, name)
            else:
                suffix = '/..namedfork/rsrc' if kind == 'resource fork' else ':WireZapTest'
                stream = pathlib.Path(path + suffix)
                if action == 'write':
                    stream.write_bytes(value)
                actual = stream.read_bytes()
            if actual != value:
                sys.exit('Native metadata marker mismatch.')
            """;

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
        Path draft = ReportReviewFiles.saveEmailDraft(drafts, reviewed);
        assertEquals(pdf, ReportReviewFiles.savePdf(folder, reviewed));
        assertEquals(draft, ReportReviewFiles.saveEmailDraft(drafts, reviewed));
        assertThrows(IOException.class, () -> ReportReviewFiles.savePdf(folder, source));

        String result = checkClipboard(root, pdf);
        Files.writeString(root.resolve("clipboard.txt"), result + System.lineSeparator());
        System.out.println(result);
    }

    private static Stream<Arguments> metadataCases() {
        List<String> kinds;
        if (OS.current() == OS.MAC) {
            kinds = List.of("Finder tag", "resource fork");
        } else if (OS.current() == OS.WINDOWS) {
            kinds = List.of("alternate data stream");
        } else {
            kinds = List.of("Linux attribute");
        }
        return kinds.stream()
                .flatMap(kind -> Stream.of(Arguments.of(kind, false), Arguments.of(kind, true)));
    }

    @ParameterizedTest(name = "{0}, email draft = {1}")
    @MethodSource("metadataCases")
    @EnabledOnOs({OS.MAC, OS.WINDOWS, OS.LINUX})
    void shouldPreserveAnnotatedFileAndRefuseHandoff(
            String kind, boolean draft, @TempDir Path folder) throws Exception {
        String reviewed = "Public reviewed fixture";
        Path file = ReportReviewFiles.savePdfForSharing(folder, reviewed, draft).path();
        byte[] expected = Files.readAllBytes(file);
        FileTime modified = Files.getLastModifiedTime(file);
        nativeMetadata(file, kind, "write");
        // Isolate secondary data from the modified-time and primary-byte checks.
        Files.setLastModifiedTime(file, modified);
        assertEquals(modified, Files.getLastModifiedTime(file));
        assertTrue(
                Arrays.equals(expected, Files.readAllBytes(file)), "Fixture primary data changed.");

        assertThrows(
                FileAlreadyExistsException.class,
                () -> ReportReviewFiles.savePdfForSharing(folder, reviewed, draft),
                "WireZap must refuse to hand off a file with a " + kind + ".");

        nativeMetadata(file, kind, "verify");
        assertTrue(
                Arrays.equals(expected, Files.readAllBytes(file)), "Existing file data changed.");
    }

    private static void nativeMetadata(Path file, String kind, String action) throws Exception {
        Process process =
                new ProcessBuilder("python", "-c", NATIVE_METADATA, file.toString(), kind, action)
                        .inheritIO()
                        .start();
        try {
            assertTrue(process.waitFor(30, TimeUnit.SECONDS), "Native metadata check timed out.");
            assertEquals(
                    0, process.exitValue(), "Native metadata " + action + " failed for " + kind);
        } finally {
            if (process.isAlive()) {
                process.destroyForcibly();
            }
        }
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

        assertTrue(
                CONTROL.equals(readNativeClipboard(root, false, "read the text control")),
                "The native clipboard did not return the synthetic control text.");
        Path controlFile = Files.writeString(root.resolve("Clipboard control ü.txt"), CONTROL);
        writeNativeControl(controlFile);
        assertClipboardFile(root, controlFile, "read the independently published control file");

        ReportPdfHandoff.copy(pdf);
        assertClipboardFile(root, pdf, "read the WireZap PDF");
        return "Native clipboard passed. A separate OS process read exactly the saved PDF file.";
    }

    private static void writeNativeControl(Path controlFile) throws Exception {
        List<String> command;
        if (OS.current() == OS.MAC) {
            command =
                    List.of(
                            "/usr/bin/swift",
                            "-e",
                            """
                            import AppKit
                            let path = ProcessInfo.processInfo.environment["WIREZAP_CLIPBOARD_CONTROL_FILE"]!
                            NSPasteboard.general.clearContents()
                            guard NSPasteboard.general.writeObjects([NSURL(fileURLWithPath: path)])
                                else { exit(20) }
                            """);
        } else if (OS.current() == OS.WINDOWS) {
            command =
                    windowsClipboardCommand(
                            "$files = [Collections.Specialized.StringCollection]::new(); "
                                    + "[void] $files.Add($env:WIREZAP_CLIPBOARD_CONTROL_FILE); "
                                    + "[Windows.Forms.Clipboard]::SetFileDropList($files)");
        } else {
            throw new IOException("No native file clipboard writer for this operating system.");
        }
        ProcessBuilder writer = new ProcessBuilder(command);
        writer.environment().put("WIREZAP_CLIPBOARD_CONTROL_FILE", controlFile.toString());
        runClipboardCommand(
                writer.redirectOutput(ProcessBuilder.Redirect.DISCARD),
                "publish the native control file");
    }

    private static void assertClipboardFile(Path root, Path expected, String phase)
            throws Exception {
        String path = readNativeClipboard(root, true, phase);
        assertFalse(path.isEmpty(), "Empty native path while attempting to " + phase);
        assertTrue(
                Files.isSameFile(expected, Path.of(path)),
                "Incorrect file while attempting to " + phase);
    }

    private static List<String> windowsClipboardCommand(String script) {
        return List.of(
                "powershell.exe",
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-STA",
                "-Command",
                "$ErrorActionPreference = 'Stop'; Add-Type -AssemblyName System.Windows.Forms; "
                        + "[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false); "
                        + script);
    }

    private static String readNativeClipboard(Path root, boolean file, String phase)
            throws Exception {
        List<String> command;
        if (OS.current() == OS.WINDOWS) {
            String read =
                    file
                            ? "$items = [Windows.Forms.Clipboard]::GetFileDropList(); if"
                                    + " ($items.Count -ne 1) { exit 22 }; [Console]::Write($items[0])"
                            : "[Console]::Write([Windows.Forms.Clipboard]::GetText())";
            command = windowsClipboardCommand(read);
        } else if (OS.current() == OS.MAC) {
            String read =
                    file
                            ? "guard let files = NSPasteboard.general.readObjects(forClasses:"
                                    + " [NSURL.self], options: [.urlReadingFileURLsOnly: true]) else"
                                    + " { exit(21) }; guard files.count == 1 else { exit(22) }; guard"
                                    + " let url = files[0] as? NSURL, url.isFileURL, let path ="
                                    + " url.path else { exit(23) }; print(path)"
                            : "print(NSPasteboard.general.string(forType: .string) ?? String())";
            command = List.of("/usr/bin/swift", "-e", "import AppKit\n" + read);
        } else {
            // The fixture is opt-in. An unsupported interactive OS must not count as a pass.
            throw new IOException("No native clipboard reader for this operating system.");
        }
        Path output = Files.createTempFile(root, "clipboard-read-", ".txt");
        try {
            runClipboardCommand(new ProcessBuilder(command).redirectOutput(output.toFile()), phase);
            return Files.readString(output, StandardCharsets.UTF_8).stripTrailing();
        } finally {
            Files.deleteIfExists(output);
        }
    }

    private static void runClipboardCommand(ProcessBuilder command, String phase) throws Exception {
        Process process = command.redirectError(ProcessBuilder.Redirect.INHERIT).start();
        try {
            assertTrue(
                    process.waitFor(60, TimeUnit.SECONDS),
                    "Native clipboard timeout trying to " + phase);
            assertEquals(
                    0,
                    process.exitValue(),
                    "Native clipboard failed to "
                            + phase
                            + " (20: write rejected, 21: file URL unavailable, 22: unexpected file"
                            + " count, 23: invalid file URL).");
        } finally {
            if (process.isAlive()) {
                process.destroyForcibly();
            }
        }
    }
}
