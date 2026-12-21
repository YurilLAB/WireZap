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
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Image;
import java.awt.event.MouseListener;
import java.awt.image.BaseMultiResolutionImage;
import java.awt.image.BufferedImage;
import javax.swing.ImageIcon;
import javax.swing.JComponent;
import org.parosproxy.paros.Constant;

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

    // Keep the legacy resource path accessible to add-ons. The file is the README wordmark.
    private static final Image WORDMARK =
            new ImageIcon(WireZapLogoIcon.class.getResource("/resource/zap-by-checkmarx.png"))
                    .getImage();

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
        // Keep the original 3:1 canvas, including the transparent side padding.
        int height = 64 * scale;
        var image = new BufferedImage(3 * height, height, BufferedImage.TYPE_INT_ARGB);
        Graphics2D g = image.createGraphics();
        try {
            if (dark) {
                g.setColor(Color.WHITE);
                g.fillRoundRect(36 * scale, 0, 120 * scale, height, 12 * scale, 12 * scale);
            }
            drawWordmark(g, 0, 0, height);
        } finally {
            g.dispose();
        }
        return image;
    }

    static void drawWordmark(Graphics2D graphics, int x, int y, int height) {
        Image scaled = WORDMARK.getScaledInstance(3 * height, height, Image.SCALE_AREA_AVERAGING);
        graphics.drawImage(new ImageIcon(scaled).getImage(), x, y, null);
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
