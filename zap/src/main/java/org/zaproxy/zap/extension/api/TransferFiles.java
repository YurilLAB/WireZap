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

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.Channels;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.DirectoryNotEmptyException;
import java.nio.file.DirectoryStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Set;
import java.util.UUID;

/** Opens transfer paths relative to directory handles, including the configured root. */
final class TransferFiles {
    private static final LinkOption NOFOLLOW = LinkOption.NOFOLLOW_LINKS;

    private TransferFiles() {}

    static void createRoot(Path root) throws IOException {
        Path absolute = root.toAbsolutePath().normalize();
        openDirectory(absolute, absolute.getRoot()).close();
    }

    static byte[] read(Path root, Path target) throws IOException {
        try (var parent = openParent(root, target, false)) {
            Path leaf = target.getFileName();
            requireRegular(parent, leaf);
            try (var input =
                    parent.newByteChannel(leaf, Set.of(StandardOpenOption.READ, NOFOLLOW))) {
                return Channels.newInputStream(input).readAllBytes();
            }
        }
    }

    static void write(Path root, Path target, byte[] contents) throws IOException {
        try (var parent = openParent(root, target, true)) {
            Path leaf = target.getFileName();
            try {
                requireRegular(parent, leaf);
                // Preserve the requirement that an existing destination be writable.
                // Opening without truncation leaves other hard links intact.
                parent.newByteChannel(leaf, Set.of(StandardOpenOption.WRITE, NOFOLLOW)).close();
            } catch (NoSuchFileException ignored) {
                // A new regular file may be uploaded.
            }
            Path pending = leaf.resolveSibling(".wirezap-upload-" + UUID.randomUUID());
            var channel =
                    parent.newByteChannel(
                            pending,
                            Set.of(
                                    StandardOpenOption.CREATE_NEW,
                                    StandardOpenOption.WRITE,
                                    NOFOLLOW),
                            PosixFilePermissions.asFileAttribute(
                                    PosixFilePermissions.fromString("rw-------")));
            boolean published = false;
            try {
                try (channel) {
                    ByteBuffer data = ByteBuffer.wrap(contents);
                    while (data.hasRemaining()) {
                        channel.write(data);
                    }
                }
                parent.move(pending, parent, leaf);
                published = true;
            } finally {
                if (!published) {
                    parent.deleteFile(pending);
                }
            }
        }
    }

    private static void requireRegular(SecureDirectoryStream<Path> parent, Path leaf)
            throws IOException {
        var attributes = parent.getFileAttributeView(leaf, BasicFileAttributeView.class, NOFOLLOW);
        if (!attributes.readAttributes().isRegularFile()) {
            throw new IOException("A transfer requires a regular file.");
        }
    }

    private static SecureDirectoryStream<Path> openParent(Path root, Path target, boolean create)
            throws IOException {
        root = root.toAbsolutePath().normalize();
        target = target.toAbsolutePath().normalize();
        if (target.equals(root) || !target.startsWith(root)) {
            throw new IOException("Expected a file below the transfer directory.");
        }
        return openDirectory(target.getParent(), create ? root : null);
    }

    private static SecureDirectoryStream<Path> openDirectory(Path absolute, Path createBelow)
            throws IOException {
        DirectoryStream<Path> root = Files.newDirectoryStream(absolute.getRoot());
        if (!(root instanceof SecureDirectoryStream<Path> current)) {
            root.close();
            throw new UnavailableException(
                    "Run WireZap on a filesystem provider with secure directory handles for API file transfer.");
        }
        try {
            for (int i = 0; i < absolute.getNameCount(); i++) {
                Path name = absolute.getName(i);
                var previous = current;
                try {
                    current = previous.newDirectoryStream(name, NOFOLLOW);
                } catch (NoSuchFileException e) {
                    if (createBelow == null || i < createBelow.getNameCount()) {
                        throw e;
                    }
                    current = createDirectory(previous, name);
                }
                previous.close();
            }
            return current;
        } catch (Throwable e) {
            current.close();
            throw e;
        }
    }

    private static synchronized SecureDirectoryStream<Path> createDirectory(
            SecureDirectoryStream<Path> parent, Path name) throws IOException {
        try {
            return parent.newDirectoryStream(name, NOFOLLOW);
        } catch (NoSuchFileException missing) {
            // SecureDirectoryStream has no mkdir operation. Move an empty private directory
            // into the pinned parent. Uploaded bytes are never written to the system temp folder.
        }
        Path tempRoot = Path.of(System.getProperty("java.io.tmpdir")).toRealPath();
        try (var staging = openDirectory(tempRoot, null)) {
            Path empty = Files.createTempDirectory(tempRoot, ".wirezap-transfer-").getFileName();
            try {
                staging.move(empty, parent, name);
            } catch (IOException e) {
                staging.deleteDirectory(empty);
                if (e instanceof AtomicMoveNotSupportedException) {
                    throw new UnavailableException(
                            "Create the destination directories before uploading when the transfer"
                                    + " directory and system temporary directory use different"
                                    + " filesystems.");
                }
                if (!(e instanceof FileAlreadyExistsException
                        || e instanceof DirectoryNotEmptyException)) {
                    throw e;
                }
            }
        }
        return parent.newDirectoryStream(name, NOFOLLOW);
    }

    static final class UnavailableException extends IOException {
        private static final long serialVersionUID = 1L;

        UnavailableException(String message) {
            super(message);
        }
    }
}
