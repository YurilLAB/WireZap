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

import java.awt.Desktop;
import java.awt.Toolkit;
import java.awt.datatransfer.DataFlavor;
import java.awt.datatransfer.Transferable;
import java.awt.datatransfer.UnsupportedFlavorException;
import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;

/** Pass an explicitly saved recipient file to the user's desktop. */
final class ReportPdfHandoff {

    private ReportPdfHandoff() {}

    static void copy(Path pdf) throws IOException {
        try {
            var contents = new PdfFile(pdf.toAbsolutePath().toFile());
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

    private record PdfFile(File file) implements Transferable {
        @Override
        public DataFlavor[] getTransferDataFlavors() {
            return new DataFlavor[] {DataFlavor.javaFileListFlavor};
        }

        @Override
        public boolean isDataFlavorSupported(DataFlavor flavor) {
            return DataFlavor.javaFileListFlavor.equals(flavor);
        }

        @Override
        public Object getTransferData(DataFlavor flavor) throws UnsupportedFlavorException {
            if (DataFlavor.javaFileListFlavor.equals(flavor)) {
                return List.of(file);
            }
            throw new UnsupportedFlavorException(flavor);
        }
    }
}
