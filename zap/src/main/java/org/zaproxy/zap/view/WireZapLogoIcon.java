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
import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Component;
import java.awt.Cursor;
import java.awt.Font;
import java.awt.GradientPaint;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Image;
import java.awt.RenderingHints;
import java.awt.event.MouseListener;
import java.awt.geom.Arc2D;
import java.awt.geom.Ellipse2D;
import java.awt.geom.Line2D;
import java.awt.geom.Path2D;
import java.awt.image.BaseMultiResolutionImage;
import java.awt.image.BufferedImage;
import javax.swing.ImageIcon;
import javax.swing.JComponent;
import org.parosproxy.paros.Constant;

/**
 * The WireZap logo, shown where the bundled Quick Start add-on shows the upstream "ZAP by
 * Checkmarx" logo. Its three start buttons get WireZap icons the same way ({@link StartButton}).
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

    /** Where the Quick Start add-on keeps its images. */
    static final String QUICK_START_RESOURCES = "/org/zaproxy/zap/extension/quickstart/resources/";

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
        if (description == null) {
            return null;
        }
        if (description.endsWith(QUICK_START_LOGO)) {
            return new WireZapLogoIcon();
        }
        StartButton button = StartButton.of(description);
        return button == null ? null : button.icon(description);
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

    /**
     * Quick Start's three start buttons, drawn in WireZap's colours with the wordmark's lightning
     * bolt in place of ZAP's icons: Automated Scan, Manual Explore and Learn More.
     */
    enum StartButton {
        SCAN("zap64x64.png"),
        EXPLORE("hud_logo_64px.png"),
        LEARN("help.png");

        /** The upstream icons' size, which the buttons and the add-on's page titles lay out for. */
        static final int SIZE = 64;

        private static final Color PURPLE = new Color(0x9300F7);
        private static final Color PURPLE_DARK = new Color(0x440077);
        private static final Color TEAL = new Color(0x22A08C);
        private static final Color TEAL_DARK = new Color(0x175953);
        private static final Color GREEN = new Color(0x5ED000);
        private static final Color GREEN_DARK = new Color(0x2E7D00);
        private static final Color BOLT_LIGHT = new Color(0xA2F500);
        private static final Color BOLT = new Color(0x48E400);
        private static final Color BOLT_EDGE = new Color(0x2F6B00);

        private final String resource;

        StartButton(String file) {
            resource = QUICK_START_RESOURCES + file;
        }

        String resource() {
            return resource;
        }

        /** The button whose upstream icon the description names, or null. */
        static StartButton of(String description) {
            for (StartButton button : values()) {
                if (description.endsWith(button.resource)) {
                    return button;
                }
            }
            return null;
        }

        ImageIcon icon(String description) {
            return new ImageIcon(new BaseMultiResolutionImage(draw(1), draw(2)), description);
        }

        BufferedImage draw(int scale) {
            var image = new BufferedImage(SIZE * scale, SIZE * scale, BufferedImage.TYPE_INT_ARGB);
            Graphics2D g = image.createGraphics();
            try {
                g.setRenderingHint(
                        RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g.setRenderingHint(
                        RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
                g.setRenderingHint(
                        RenderingHints.KEY_TEXT_ANTIALIASING,
                        RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
                g.scale(scale, scale);
                switch (this) {
                    case SCAN -> paintScan(g);
                    case EXPLORE -> paintExplore(g);
                    case LEARN -> paintLearn(g);
                }
            } finally {
                g.dispose();
            }
            return image;
        }

        /** A radar sweep on a purple disc, crossed by the green bolt. */
        private static void paintScan(Graphics2D g) {
            disc(g, PURPLE, PURPLE_DARK);
            g.setStroke(new BasicStroke(1.5f));
            g.setColor(new Color(255, 255, 255, 120));
            g.draw(new Ellipse2D.Float(22, 22, 20, 20));
            g.draw(new Ellipse2D.Float(13, 13, 38, 38));
            g.setStroke(new BasicStroke(1f));
            g.setColor(new Color(255, 255, 255, 60));
            g.draw(new Line2D.Float(32, 9, 32, 55));
            g.draw(new Line2D.Float(9, 32, 55, 32));
            g.setPaint(
                    new GradientPaint(
                            32,
                            10,
                            new Color(255, 255, 255, 120),
                            50,
                            30,
                            new Color(255, 255, 255, 0)));
            g.fill(new Arc2D.Float(10, 10, 44, 44, 90, -75, Arc2D.PIE));
            bolt(g, 17, 8, 50);
        }

        /** A compass on a teal disc, its needle in the bolt's green. */
        private static void paintExplore(Graphics2D g) {
            disc(g, TEAL, TEAL_DARK);
            g.setColor(new Color(255, 255, 255, 210));
            g.setStroke(new BasicStroke(2f));
            g.draw(new Ellipse2D.Float(13, 13, 38, 38));
            g.setStroke(new BasicStroke(2f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            for (int i = 0; i < 4; i++) {
                double angle = Math.PI / 2 * i;
                g.draw(
                        new Line2D.Double(
                                32 + 15 * Math.cos(angle),
                                32 + 15 * Math.sin(angle),
                                32 + 18.5 * Math.cos(angle),
                                32 + 18.5 * Math.sin(angle)));
            }
            Graphics2D needle = (Graphics2D) g.create();
            try {
                needle.rotate(Math.toRadians(35), 32, 32);
                var north = new Path2D.Float();
                north.moveTo(32, 12);
                north.lineTo(37, 32);
                north.lineTo(27, 32);
                north.closePath();
                var south = new Path2D.Float();
                south.moveTo(32, 52);
                south.lineTo(37, 32);
                south.lineTo(27, 32);
                south.closePath();
                needle.setColor(Color.WHITE);
                needle.fill(south);
                needle.setPaint(new GradientPaint(32, 12, BOLT_LIGHT, 32, 32, BOLT));
                needle.fill(north);
                needle.setColor(BOLT_EDGE);
                needle.setStroke(
                        new BasicStroke(1f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                needle.draw(north);
            } finally {
                needle.dispose();
            }
            g.setColor(Color.WHITE);
            g.fill(new Ellipse2D.Float(29.3f, 29.3f, 5.4f, 5.4f));
            g.setColor(TEAL_DARK);
            g.setStroke(new BasicStroke(1f));
            g.draw(new Ellipse2D.Float(29.3f, 29.3f, 5.4f, 5.4f));
        }

        /** A question mark on a green disc. */
        private static void paintLearn(Graphics2D g) {
            disc(g, GREEN, GREEN_DARK);
            var font = new Font(Font.SANS_SERIF, Font.BOLD, 40);
            var glyph = font.createGlyphVector(g.getFontRenderContext(), "?");
            var box = glyph.getVisualBounds();
            float x = (float) (32 - box.getCenterX());
            float y = (float) (32 - box.getCenterY());
            g.setColor(new Color(0, 0, 0, 60));
            g.fill(glyph.getOutline(x + 1, y + 1.5f));
            g.setColor(Color.WHITE);
            g.fill(glyph.getOutline(x, y));
        }

        private static void disc(Graphics2D g, Color light, Color dark) {
            var disc = new Ellipse2D.Float(4, 4, 56, 56);
            g.setPaint(new GradientPaint(14, 6, light, 50, 60, dark));
            g.fill(disc);
            g.setPaint(
                    new GradientPaint(
                            0,
                            6,
                            new Color(255, 255, 255, 70),
                            0,
                            32,
                            new Color(255, 255, 255, 0)));
            g.fill(new Ellipse2D.Float(11, 6, 42, 26));
            g.setColor(dark.darker());
            g.setStroke(new BasicStroke(1.2f));
            g.draw(disc);
        }

        /** The wordmark's lightning bolt, {@code height} high with its top left at (x, y). */
        private static void bolt(Graphics2D g, float x, float y, float height) {
            // The bolt of resources-src/icon/wirezap.svg, on its 128 grid: 81 wide, 119 high.
            float[] points = {
                75, 27, 124, 5, 96, 49, 123, 49, 87, 83, 111, 83, 100, 101, 68, 101, 43, 124, 85,
                66, 58, 66, 89, 27
            };
            float scale = height / 119f;
            var path = new Path2D.Float();
            for (int i = 0; i < points.length; i += 2) {
                float px = x + (points[i] - 43) * scale;
                float py = y + (points[i + 1] - 5) * scale;
                if (i == 0) {
                    path.moveTo(px, py);
                } else {
                    path.lineTo(px, py);
                }
            }
            path.closePath();
            g.setColor(new Color(255, 255, 255, 235));
            g.setStroke(new BasicStroke(3.4f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            g.draw(path);
            g.setPaint(new GradientPaint(x, y, BOLT_LIGHT, x, y + height, BOLT));
            g.fill(path);
            g.setColor(BOLT_EDGE);
            g.setStroke(new BasicStroke(1.2f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            g.draw(path);
        }
    }
}
