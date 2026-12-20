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

import com.formdev.flatlaf.FlatLaf;
import java.awt.Color;
import java.awt.Component;
import java.awt.Cursor;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Image;
import java.awt.RenderingHints;
import java.awt.event.MouseListener;
import java.awt.image.BaseMultiResolutionImage;
import java.awt.image.BufferedImage;
import javax.swing.ImageIcon;
import javax.swing.JComponent;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.utils.FontUtils;

/**
 * The WireZap logo, shown where the bundled Quick Start add-on shows the upstream "ZAP by
 * Checkmarx" logo.
 *
 * <p>The add-on loads that logo through {@link org.zaproxy.zap.utils.DisplayUtils#getScaledIcon}
 * and makes its label open the Checkmarx website. WireZap replaces the image there, and removes
 * that link from each label the first time the label paints this logo.
 */
public final class WireZapLogoIcon extends ImageIcon {

    private static final long serialVersionUID = 1L;

    /** The resource path of the upstream logo in the Quick Start add-on. */
    static final String QUICK_START_LOGO =
            "/org/zaproxy/zap/extension/quickstart/resources/ZAP_by_Checkmarx_logo.png";

    private static final String QUICK_START_PACKAGE = "org.zaproxy.zap.extension.quickstart.";

    // The wordmark colours of the WireZap Light and Dark themes, and a quieter tone for the credit.
    private static final Color NAME_LIGHT = new Color(0x175953);
    private static final Color NAME_DARK = new Color(0x8ddfd0);
    private static final Color CREDIT_LIGHT = new Color(0x4a5d5a);
    private static final Color CREDIT_DARK = new Color(0xb5c7c3);

    // Close to the 64 pixel height of the logo it replaces, so the add-on's layout is unchanged.
    private static final float NAME_SIZE = 32f;
    private static final float CREDIT_SIZE = 13f;
    private static final int PADDING = 2;

    private boolean dark;

    WireZapLogoIcon() {
        dark = FlatLaf.isLafDark();
        setImage(create(dark));
        setDescription(name() + ", " + credit());
    }

    /**
     * Returns the WireZap logo in place of an upstream logo.
     *
     * @param icon an icon being loaded for display.
     * @return the WireZap logo if {@code icon} is the Quick Start "ZAP by Checkmarx" logo, or
     *     {@code null} otherwise.
     */
    public static ImageIcon replacing(ImageIcon icon) {
        String description = icon.getDescription();
        return description != null && description.endsWith(QUICK_START_LOGO)
                ? new WireZapLogoIcon()
                : null;
    }

    @Override
    public synchronized void paintIcon(Component c, Graphics g, int x, int y) {
        if (c instanceof JComponent component) {
            removeUpstreamLink(component);
        }
        boolean nowDark = FlatLaf.isLafDark();
        if (nowDark != dark) {
            dark = nowDark;
            setImage(create(dark));
        }
        super.paintIcon(c, g, x, y);
    }

    /**
     * Removes the Quick Start add-on's link to the Checkmarx website, and its hand cursor, from a
     * component that shows this logo.
     */
    static void removeUpstreamLink(JComponent component) {
        boolean linked = false;
        for (MouseListener listener : component.getMouseListeners()) {
            if (listener.getClass().getName().startsWith(QUICK_START_PACKAGE)) {
                component.removeMouseListener(listener);
                linked = true;
            }
        }
        if (linked
                || (component.isCursorSet()
                        && component.getCursor().getType() == Cursor.HAND_CURSOR)) {
            component.setCursor(null);
        }
    }

    private static Image create(boolean dark) {
        return new BaseMultiResolutionImage(render(dark, 1), render(dark, 2));
    }

    private static BufferedImage render(boolean dark, int scale) {
        Font base = FontUtils.getQuicksandBoldFont();
        Font nameFont = base.deriveFont(NAME_SIZE * scale);
        Font creditFont = base.deriveFont(CREDIT_SIZE * scale);
        String name = name();
        String credit = credit();

        var probe = new BufferedImage(1, 1, BufferedImage.TYPE_INT_ARGB).createGraphics();
        FontMetrics nameMetrics = probe.getFontMetrics(nameFont);
        FontMetrics creditMetrics = probe.getFontMetrics(creditFont);
        probe.dispose();

        int padding = PADDING * scale;
        int width =
                Math.max(nameMetrics.stringWidth(name), creditMetrics.stringWidth(credit))
                        + 2 * padding;
        int height =
                nameMetrics.getAscent()
                        + nameMetrics.getDescent()
                        + creditMetrics.getAscent()
                        + creditMetrics.getDescent()
                        + 2 * padding;
        var image = new BufferedImage(width, height, BufferedImage.TYPE_INT_ARGB);
        Graphics2D g = image.createGraphics();
        try {
            g.setRenderingHint(
                    RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            g.setRenderingHint(
                    RenderingHints.KEY_FRACTIONALMETRICS,
                    RenderingHints.VALUE_FRACTIONALMETRICS_ON);
            int baseline = padding + nameMetrics.getAscent();
            g.setFont(nameFont);
            g.setColor(dark ? NAME_DARK : NAME_LIGHT);
            g.drawString(name, padding, baseline);
            g.setFont(creditFont);
            g.setColor(dark ? CREDIT_DARK : CREDIT_LIGHT);
            g.drawString(
                    credit,
                    padding,
                    baseline + nameMetrics.getDescent() + creditMetrics.getAscent());
        } finally {
            g.dispose();
        }
        return image;
    }

    private static String name() {
        return Constant.getProductName();
    }

    private static String credit() {
        String key = "wirezap.desktop.basedon";
        return Constant.messages != null && Constant.messages.containsKey(key)
                ? Constant.messages.getString(key)
                : "Based on ZAP";
    }
}
