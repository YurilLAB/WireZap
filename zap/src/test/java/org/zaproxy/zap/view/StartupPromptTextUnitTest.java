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
package org.zaproxy.zap.view;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Locale;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.zaproxy.zap.utils.I18N;

/** Unit tests for the English text of prompts that can appear while WireZap starts. */
class StartupPromptTextUnitTest {

    private static final Pattern ZAP = Pattern.compile("\\bZAP\\b");

    private static I18N messages;

    @BeforeAll
    static void loadMessages() {
        messages = new I18N(Locale.ENGLISH);
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "database.newsession.question",
                "cfu.label.norecentcfu",
                "cfu.label.oldzap",
                "cfu.label.outofdatezap",
                "start.db.error",
                "start.gui.dialog.fatal.error.init",
                "start.gui.dialog.fatal.error.message",
                "start.gui.dialog.fatal.error.title",
                "start.gui.headless",
                "start.title.error"
            })
    void shouldNameWireZapNotZap(String key) {
        String text = messages.getString(key);
        assertFalse(ZAP.matcher(text).find(), text);
        assertTrue(text.contains("WireZap") || key.equals("cfu.label.norecentcfu"), text);
    }

    @Test
    void shouldKeepTheZapReleaseNameWhenOfferingToCloseWireZap() {
        String text = messages.getString("cfu.confirm.launch");
        assertTrue(text.startsWith("The latest ZAP release: {0}"), text);
        assertTrue(text.endsWith("close WireZap?"), text);
    }
}
