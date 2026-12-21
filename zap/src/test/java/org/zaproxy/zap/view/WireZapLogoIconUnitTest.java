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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.Cursor;
import java.awt.event.MouseAdapter;
import java.awt.image.BufferedImage;
import java.awt.image.MultiResolutionImage;
import java.util.List;
import java.util.Locale;
import javax.swing.ImageIcon;
import javax.swing.JLabel;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.extension.quickstart.UpstreamLogoLink;
import org.zaproxy.zap.utils.DisplayUtils;
import org.zaproxy.zap.utils.I18N;

/** Unit tests for {@link WireZapLogoIcon}. */
class WireZapLogoIconUnitTest {

    private static final String ADD_ON = "jar:file:/zap/plugin/quickstart-release-60.zap!";

    private I18N previous;

    @BeforeEach
    void useEnglishMessages() {
        previous = Constant.messages;
        Constant.messages = new I18N(Locale.ENGLISH);
    }

    @AfterEach
    void restoreMessages() {
        Constant.messages = previous;
    }

    private static ImageIcon icon(String description) {
        return new ImageIcon(new BufferedImage(193, 64, BufferedImage.TYPE_INT_ARGB), description);
    }

    @Test
    void shouldReplaceOnlyTheQuickStartLogoWhenAnAddOnLoadsIt() {
        // Given
        var upstream = icon(ADD_ON + WireZapLogoIcon.QUICK_START_LOGO);
        var other = icon(ADD_ON + "/org/zaproxy/zap/extension/quickstart/resources/zap64x64.png");
        // When
        var replaced = DisplayUtils.getScaledIcon(upstream);
        var kept = DisplayUtils.getScaledIcon(other);
        // Then
        assertInstanceOf(WireZapLogoIcon.class, replaced);
        assertNotSame(upstream, replaced);
        assertSame(other, kept);
    }

    @Test
    void shouldShowTheWireZapNameAndCreditAtAboutTheReplacedLogoSize() {
        // When
        var logo =
                (WireZapLogoIcon) WireZapLogoIcon.replacing(icon(WireZapLogoIcon.QUICK_START_LOGO));
        // Then
        assertEquals("WireZap, Based on ZAP", logo.getDescription());
        assertTrue(
                logo.getIconHeight() >= 40 && logo.getIconHeight() <= 64,
                logo.getIconWidth() + "x" + logo.getIconHeight());
        assertTrue(logo.getIconWidth() > logo.getIconHeight());
        var variants = ((MultiResolutionImage) logo.getImage()).getResolutionVariants();
        assertEquals(2, variants.size());
        for (var variant : variants) {
            assertWireZapColours((BufferedImage) variant);
        }
    }

    @Test
    void splashShouldShowTheWordmarkInsideTheLaptopAtBothResolutions() {
        var logo = SplashScreen.createSplashScreenImage();
        assertEquals("WireZap", logo.getDescription());
        var variants = ((MultiResolutionImage) logo.getImage()).getResolutionVariants();
        assertEquals(2, variants.size());
        for (var variant : variants) {
            var image = (BufferedImage) variant;
            int width = image.getWidth();
            int height = image.getHeight();
            assertWireZapColours(
                    image.getSubimage(width / 6, height / 2, width * 2 / 3, height / 4));
        }
    }

    @Test
    void windowIconsShouldUseWireZapAtEverySize() {
        var icons = DisplayUtils.getZapIconImages();
        assertFalse(icons.isEmpty());
        for (var image : icons) {
            var icon = new ImageIcon(image);
            var rendered =
                    new BufferedImage(
                            icon.getIconWidth(), icon.getIconHeight(), BufferedImage.TYPE_INT_ARGB);
            var g = rendered.createGraphics();
            try {
                icon.paintIcon(null, g, 0, 0);
            } finally {
                g.dispose();
            }
            assertWireZapColours(rendered);
        }
    }

    private static void assertWireZapColours(BufferedImage image) {
        int purple = 0;
        int green = 0;
        for (int x = 0; x < image.getWidth(); x++) {
            for (int y = 0; y < image.getHeight(); y++) {
                int argb = image.getRGB(x, y);
                if ((argb >>> 24) < 192) {
                    continue;
                }
                int r = (argb >> 16) & 255;
                int g = (argb >> 8) & 255;
                int b = argb & 255;
                if (r > 48 && g < 60 && b > 90) {
                    purple++;
                }
                if (r < 200 && g > 190 && b < 70) {
                    green++;
                }
            }
        }
        int minimum = image.getWidth() * image.getHeight() / 40;
        assertTrue(purple > minimum && green > minimum, "Missing WireZap lettering or bolt");
    }

    @Test
    void shouldRemoveTheCheckmarxLinkAndHandCursorFromALabelThatPaintsIt() {
        // Given
        var logo = WireZapLogoIcon.replacing(icon(WireZapLogoIcon.QUICK_START_LOGO));
        var label = new JLabel(logo);
        label.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        var link = new UpstreamLogoLink();
        var own = new MouseAdapter() {};
        label.addMouseListener(link);
        label.addMouseListener(own);
        var graphics = new BufferedImage(200, 80, BufferedImage.TYPE_INT_ARGB).createGraphics();
        // When
        logo.paintIcon(label, graphics, 0, 0);
        graphics.dispose();
        // Then
        assertEquals(List.of(own), List.of(label.getMouseListeners()));
        assertFalse(label.isCursorSet());
    }
}
