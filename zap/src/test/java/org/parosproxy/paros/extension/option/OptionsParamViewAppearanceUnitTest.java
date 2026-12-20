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
package org.parosproxy.paros.extension.option;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import java.util.Locale;
import javax.swing.LookAndFeel;
import javax.swing.UIManager;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.utils.I18N;
import org.zaproxy.zap.utils.ZapXmlConfiguration;
import org.zaproxy.zap.view.WireZapDarkLaf;
import org.zaproxy.zap.view.WireZapLightLaf;

class OptionsParamViewAppearanceUnitTest {

    private static I18N originalMessages;

    @BeforeAll
    static void loadMessages() {
        originalMessages = Constant.messages;
        Constant.messages = new I18N(Locale.ENGLISH);
    }

    @AfterAll
    static void restoreMessages() {
        Constant.messages = originalMessages;
    }

    @Test
    void newProfilesUseTheWireZapLightTheme() {
        OptionsParamView options = new OptionsParamView();
        options.load(new ZapXmlConfiguration());

        assertEquals(WireZapLightLaf.NAME, options.getLookAndFeel());
        assertEquals(WireZapLightLaf.class.getName(), options.getLookAndFeelInfo().getClassName());
    }

    @Test
    void classOnlyProfilesDoNotAcquireTheDefaultThemeName() {
        var installed = UIManager.getInstalledLookAndFeels()[0];
        var config = new ZapXmlConfiguration();
        config.setProperty(OptionsParamView.LOOK_AND_FEEL_CLASS, installed.getClassName());
        var options = new OptionsParamView();
        options.load(config);

        assertEquals(installed.getName(), options.getLookAndFeel());
        assertEquals(installed.getClassName(), options.getLookAndFeelInfo().getClassName());
    }

    @Test
    void legacyNameOnlySelectionIsPreserved() {
        var config = new ZapXmlConfiguration();
        config.setProperty(OptionsParamView.LOOK_AND_FEEL, "Flat Dark");
        var options = new OptionsParamView();
        options.load(config);

        assertEquals("Flat Dark", options.getLookAndFeel());
    }

    @ParameterizedTest
    @ValueSource(classes = {WireZapLightLaf.class, WireZapDarkLaf.class})
    void bothPackagedPalettesSupplyDistinctTabAndSelectionSurfaces(Class<? extends LookAndFeel> cls)
            throws ReflectiveOperationException {
        var defaults = cls.getConstructor().newInstance().getDefaults();

        assertNotEquals(
                defaults.getColor("TabbedPane.background"),
                defaults.getColor("TabbedPane.selectedBackground"));
        assertEquals(
                defaults.getColor("TabbedPane.underlineColor"),
                defaults.getColor("TabbedPane.inactiveUnderlineColor"));
        assertNotEquals(
                defaults.getColor("Table.selectionBackground"),
                defaults.getColor("Table.selectionForeground"));
    }
}
