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
package org.zaproxy.zap.extension.api;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.util.Arrays;
import java.util.Map;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class TransferFilesUnitTest {

    @TempDir Path temp;

    private Path transferRoot() throws IOException {
        Path root = temp.toRealPath();
        try (var directory = Files.newDirectoryStream(root)) {
            assumeTrue(directory instanceof SecureDirectoryStream);
        }
        return Files.createDirectory(root.resolve("transfer"));
    }

    @Test
    void shouldRoundTripAndReplaceOrdinaryNestedFiles() throws IOException {
        Path root = transferRoot();
        Path file = root.resolve("edition/notes/chapter.txt");
        byte[] initial = {1, 2, 3};
        TransferFiles.write(root, file, initial);
        assertArrayEquals(initial, TransferFiles.read(root, file));
        TransferFiles.write(root, file, new byte[] {4});
        assertArrayEquals(new byte[] {4}, Files.readAllBytes(file));
        assertThrows(IOException.class, () -> TransferFiles.read(root, file.getParent()));
    }

    @Test
    void shouldRequireOrdinaryDirectoryAndLeafEntries() throws IOException {
        Path root = transferRoot();
        Path notes = Files.createDirectory(root.resolve("notes"));
        Path file = Files.writeString(notes.resolve("chapter"), "original");
        Path leafLink = Files.createSymbolicLink(root.resolve("chapter-link"), file);
        Path parentLink = Files.createSymbolicLink(root.resolve("notes-link"), notes);
        Path rootLink = Files.createSymbolicLink(root.resolveSibling("transfer-link"), root);
        for (Path name : new Path[] {leafLink, parentLink.resolve("chapter")}) {
            assertThrows(IOException.class, () -> TransferFiles.read(root, name));
            assertThrows(IOException.class, () -> TransferFiles.write(root, name, new byte[0]));
        }
        Path linkedFile = rootLink.resolve("notes/chapter");
        assertThrows(IOException.class, () -> TransferFiles.read(rootLink, linkedFile));
        assertThrows(
                IOException.class, () -> TransferFiles.write(rootLink, linkedFile, new byte[0]));
        assertEquals("original", Files.readString(file));
        assertTrue(Files.isSymbolicLink(leafLink));
        assertThrows(
                IOException.class,
                () -> TransferFiles.write(root, parentLink.resolve("other"), new byte[0]));
        assertFalse(Files.exists(notes.resolve("other")));
        assertThrows(IOException.class, () -> TransferFiles.write(root, root, new byte[0]));
    }

    @Test
    void shouldInitializeOnlyOrdinaryTransferDirectories() throws IOException {
        Path root = transferRoot();
        Path nested = root.resolve("new/editions");
        TransferFiles.createRoot(nested);
        TransferFiles.createRoot(nested);
        assertTrue(Files.isDirectory(nested));
        Path alias = Files.createSymbolicLink(root.resolve("alias"), nested);
        assertThrows(IOException.class, () -> TransferFiles.createRoot(alias.resolve("notes")));
        assertFalse(Files.exists(nested.resolve("notes")));
    }

    @Test
    void shouldKeepAnExistingLinkedCopyIntactOnReplacement() throws IOException {
        Path root = transferRoot();
        Path original = Files.writeString(root.resolve("edition.txt"), "first");
        Path saved = Files.createLink(root.resolve("saved-edition.txt"), original);
        TransferFiles.write(root, original, new byte[] {3});
        assertEquals("first", Files.readString(saved));
        assertArrayEquals(new byte[] {3}, TransferFiles.read(root, original));
    }

    @Test
    void shouldPublishCompleteFilesWhenWritersShareNewDirectories() throws Exception {
        Path root = transferRoot();
        Path file = root.resolve("shared/edition/chapter");
        var workers = Executors.newFixedThreadPool(2);
        try {
            byte[] first = new byte[65536];
            byte[] second = new byte[65536];
            Arrays.fill(second, (byte) 1);
            var a =
                    workers.submit(
                            () -> {
                                TransferFiles.write(root, file, first);
                                return null;
                            });
            var b =
                    workers.submit(
                            () -> {
                                TransferFiles.write(root, file, second);
                                return null;
                            });
            a.get();
            b.get();
            byte[] actual = TransferFiles.read(root, file);
            assertTrue(Arrays.equals(actual, first) || Arrays.equals(actual, second));
        } finally {
            workers.shutdownNow();
        }
    }

    @Test
    void shouldReportUnsupportedProviderWithoutWriting() throws IOException {
        try (var archive =
                FileSystems.newFileSystem(temp.resolve("fixture.zip"), Map.of("create", "true"))) {
            Path root = archive.getPath("/");
            Path file = root.resolve("chapter.txt");
            TransferFiles.UnavailableException e =
                    assertThrows(
                            TransferFiles.UnavailableException.class,
                            () -> TransferFiles.write(root, file, new byte[0]));
            assertTrue(e.getMessage().contains("secure directory handles"));
            assertFalse(Files.exists(file));
            assertThrows(
                    TransferFiles.UnavailableException.class, () -> TransferFiles.read(root, file));
        }
    }
}
