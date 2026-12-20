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

import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Component;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.geom.Path2D;
import javax.swing.Icon;
import javax.swing.UIManager;
import org.zaproxy.zap.utils.DisplayUtils;

/** Scalable session controls that follow the active look and feel. */
enum SessionToolbarIcon implements Icon {
    NEW,
    OPEN,
    SAVE,
    SNAPSHOT,
    PROPERTIES,
    OPTIONS;

    @Override
    public int getIconWidth() {
        return DisplayUtils.getScaledSize(18);
    }

    @Override
    public int getIconHeight() {
        return getIconWidth();
    }

    @Override
    public void paintIcon(Component c, Graphics graphics, int x, int y) {
        Graphics2D g = (Graphics2D) graphics.create();
        try {
            g.translate(x, y);
            double scale = getIconWidth() / 20d;
            g.scale(scale, scale);
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            Color ink = c == null ? UIManager.getColor("Label.foreground") : c.getForeground();
            if (c != null && !c.isEnabled()) {
                Color disabled = UIManager.getColor("Label.disabledForeground");
                if (disabled != null) {
                    ink = disabled;
                }
            }
            if (ink != null) {
                g.setColor(ink);
            }
            g.setStroke(new BasicStroke(1.5f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            switch (this) {
                case NEW -> {
                    line(g, 4, 2, 11, 2, 16, 7, 16, 18, 4, 18, 4, 2);
                    line(g, 11, 2, 11, 7, 16, 7);
                }
                case OPEN -> {
                    line(g, 2, 15, 2, 5, 7, 5, 9, 7, 16, 7, 16, 9);
                    line(g, 2, 16, 5, 9, 18, 9, 15, 16, 2, 16);
                }
                case SAVE -> {
                    line(g, 3, 3, 14, 3, 17, 6, 17, 17, 3, 17, 3, 3);
                    line(g, 6, 3, 6, 8, 13, 8, 13, 3);
                    g.drawRect(6, 11, 8, 6);
                }
                case SNAPSHOT -> {
                    line(g, 2, 6, 6, 6, 8, 3, 12, 3, 14, 6, 18, 6, 18, 16, 2, 16, 2, 6);
                    g.drawOval(7, 8, 6, 6);
                }
                case PROPERTIES -> {
                    g.drawRoundRect(4, 2, 12, 16, 3, 3);
                    g.drawLine(7, 6, 13, 6);
                    g.drawLine(7, 10, 13, 10);
                    g.drawLine(7, 14, 10, 14);
                }
                case OPTIONS -> {
                    g.drawLine(3, 6, 6, 6);
                    g.drawOval(6, 4, 4, 4);
                    g.drawLine(10, 6, 17, 6);
                    g.drawLine(3, 14, 10, 14);
                    g.drawOval(10, 12, 4, 4);
                    g.drawLine(14, 14, 17, 14);
                }
            }
        } finally {
            g.dispose();
        }
    }

    private static void line(Graphics2D g, int... points) {
        Path2D path = new Path2D.Float();
        path.moveTo(points[0], points[1]);
        for (int i = 2; i < points.length; i += 2) {
            path.lineTo(points[i], points[i + 1]);
        }
        g.draw(path);
    }
}
