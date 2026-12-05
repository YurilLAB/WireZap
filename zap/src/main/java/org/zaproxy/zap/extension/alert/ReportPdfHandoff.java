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

import java.awt.Desktop;
import java.awt.Toolkit;
import java.awt.datatransfer.DataFlavor;
import java.awt.datatransfer.SystemFlavorMap;
import java.awt.datatransfer.Transferable;
import java.awt.datatransfer.UnsupportedFlavorException;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import org.parosproxy.paros.Constant;

/** Pass an explicitly saved recipient file to the user's desktop. */
final class ReportPdfHandoff {

    private static final DataFlavor MAC_FILE_URL =
            new DataFlavor("application/x-wirezap-file-url;class=\"[B\"", "File URL");

    private ReportPdfHandoff() {}

    static void copy(Path pdf) throws IOException {
        try {
            boolean mac = Constant.isMacOsX();
            if (mac) {
                // AppKit readers request a file URL. AWT advertises its Java file list under
                // a legacy pasteboard type on macOS. Keep both forms for native and Java clients.
                if (!(SystemFlavorMap.getDefaultFlavorMap() instanceof SystemFlavorMap map)) {
                    throw new IOException("The native clipboard file format is unavailable.");
                }
                map.setNativesForFlavor(MAC_FILE_URL, new String[] {"public.file-url"});
            }
            var contents = new PdfFile(pdf.toAbsolutePath().toFile(), mac);
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(contents, null);
        } catch (IllegalStateException | UnsupportedOperationException | SecurityException e) {
            throw new IOException("PDF clipboard is unavailable.", e);
        }
    }

    static boolean openDraft(Path draft) {
        try {
            if (Desktop.isDesktopSupported()
                    && Desktop.getDesktop().isSupported(Desktop.Action.OPEN)) {
                Desktop.getDesktop().open(draft.toFile());
                return true;
            }
        } catch (IOException
                | UnsupportedOperationException
                | SecurityException
                | IllegalArgumentException e) {
            // The draft is already saved and can be opened manually.
        }
        return false;
    }

    private record PdfFile(File file, boolean includeMacFileUrl) implements Transferable {
        @Override
        public DataFlavor[] getTransferDataFlavors() {
            return includeMacFileUrl
                    ? new DataFlavor[] {DataFlavor.javaFileListFlavor, MAC_FILE_URL}
                    : new DataFlavor[] {DataFlavor.javaFileListFlavor};
        }

        @Override
        public boolean isDataFlavorSupported(DataFlavor flavor) {
            return DataFlavor.javaFileListFlavor.equals(flavor)
                    || (includeMacFileUrl && MAC_FILE_URL.equals(flavor));
        }

        @Override
        public Object getTransferData(DataFlavor flavor) throws UnsupportedFlavorException {
            if (DataFlavor.javaFileListFlavor.equals(flavor)) {
                return List.of(file);
            }
            if (includeMacFileUrl && MAC_FILE_URL.equals(flavor)) {
                return file.toPath().toUri().toASCIIString().getBytes(StandardCharsets.UTF_8);
            }
            throw new UnsupportedFlavorException(flavor);
        }
    }
}
