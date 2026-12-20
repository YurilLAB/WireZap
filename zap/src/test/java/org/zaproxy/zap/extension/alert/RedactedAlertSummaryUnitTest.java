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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class RedactedAlertSummaryUnitTest {
    @TempDir Path directory;

    private static final RedactedAlertSummary SUMMARY = new RedactedAlertSummary(6, 5, 4, 3, 2, 1);

    @Test
    void outputOnlyContainsTheFixedPublicTextAndCounts() throws Exception {
        SUMMARY.write(directory);
        Path output = directory.resolve(RedactedAlertSummary.FILE_NAME);
        assertEquals(
                """
                WireZap alert summary

                Instance counts in the unfiltered desktop Alerts tree.
                Duplicate suppression and display limits apply.

                High: 6
                Medium: 5
                Low: 4
                Informational: 3
                Marked false positive: 2
                Unclassified: 1
                """,
                Files.readString(output));
        assertEquals(315532800000L, Files.getLastModifiedTime(output).toMillis());
        if (Files.getFileStore(directory).supportsFileAttributeView(PosixFileAttributeView.class)) {
            assertEquals(
                    PosixFilePermissions.fromString("rw-------"),
                    Files.getPosixFilePermissions(output));
        }
    }

    @Test
    void existingOutputIsPreservedAndTemporaryFileIsRemoved() throws Exception {
        Path output =
                Files.writeString(directory.resolve(RedactedAlertSummary.FILE_NAME), "existing");
        assertThrows(FileAlreadyExistsException.class, () -> SUMMARY.write(directory));
        assertEquals("existing", Files.readString(output));
        try (var entries = Files.list(directory)) {
            assertEquals(List.of(output), entries.toList());
        }
    }

    @Test
    void neitherOutputSymlinksNorSelectedDirectorySymlinksAreFollowed() throws Exception {
        assumeTrue(
                Files.getFileStore(directory)
                        .supportsFileAttributeView(PosixFileAttributeView.class));
        Path target = directory.resolve("private-target");
        Path output = directory.resolve(RedactedAlertSummary.FILE_NAME);
        Files.createSymbolicLink(output, target);
        assertThrows(IOException.class, () -> SUMMARY.write(directory));
        assertFalse(Files.exists(target));
        Files.delete(output);

        Path link = Files.createSymbolicLink(directory.resolve("alias"), directory);
        assertThrows(IOException.class, () -> SUMMARY.write(link));
        assertFalse(Files.exists(output));
    }

    @Test
    void concurrentExportsPublishOneWholeSummary() throws Exception {
        var other = new RedactedAlertSummary(1, 2, 3, 4, 5, 6);
        var executor = Executors.newFixedThreadPool(2);
        try {
            var start = new CountDownLatch(1);
            var first = executor.submit(attempt(SUMMARY, start));
            var second = executor.submit(attempt(other, start));
            start.countDown();
            boolean won = first.get();
            assertEquals(!won, second.get());
            Path output = directory.resolve(RedactedAlertSummary.FILE_NAME);
            assertEquals(won ? SUMMARY.text() : other.text(), Files.readString(output));
            try (var entries = Files.list(directory)) {
                assertEquals(List.of(output), entries.toList());
            }
        } finally {
            executor.shutdownNow();
        }
    }

    private Callable<Boolean> attempt(RedactedAlertSummary summary, CountDownLatch start) {
        return () -> {
            start.await();
            try {
                summary.write(directory);
                return true;
            } catch (FileAlreadyExistsException e) {
                return false;
            }
        };
    }
}
