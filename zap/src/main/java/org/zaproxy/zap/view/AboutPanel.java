/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2010 The ZAP Development Team
 * Changes made for WireZap are copyright The WireZap Development Team.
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

import java.awt.Color;
import java.awt.Dimension;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.util.Calendar;
import java.util.List;
import java.util.function.Predicate;
import javax.swing.BorderFactory;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.UIManager;
import javax.swing.plaf.basic.BasicHTML;
import javax.swing.text.View;
import org.jdesktop.swingx.JXHyperlink;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.utils.DesktopUtils;
import org.zaproxy.zap.utils.DisplayUtils;
import org.zaproxy.zap.utils.FontUtils;
import org.zaproxy.zap.utils.ZapHtmlLabel;

public class AboutPanel extends JPanel {

    private static final long serialVersionUID = 1L;

    /** The year WireZap's first release came out, where its copyright starts. */
    static final int FIRST_YEAR = 2026;

    /** ZAP's copyright, for the ZAP code WireZap is built on. */
    static final String ZAP_COPYRIGHT = "Copyright (C) 2010-2026 ZAP Development Team";

    private static final String LICENSE_DETAIL =
            "<html><body><p>This program is free software; "
                    + "you can redistribute it and/or modify it under the terms of the Apache License, "
                    + "Version 2.0.  This program is distributed in the hope that it will be useful, but "
                    + "WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS "
                    + "FOR A PARTICULAR PURPOSE.  See the Apache License, Version 2.0 License for more details."
                    + "</p></body></html>";

    private static final String OTHER_LICENSE =
            "<html><body><p>WireZap is based on ZAP, "
                    + ZAP_COPYRIGHT
                    + ", which is also licensed under the Apache License, Version 2.0. Files that come from"
                    + " ZAP keep ZAP's copyright notice, and say so where WireZap has changed them.</p>"
                    + "<p>ZAP is a fork of the "
                    + "open source Paros Proxy product developed by Chinotec Technologies Company.</p>"
                    + "<p>The Paros Proxy code is Copyright (C) 2003-2005 Chinotec Technologies Company and is "
                    + "licenced under the Clarified Artistic License as published by the Free Software Foundation.</p>"
                    + "<p>This product includes softwares developed by the Apache Software Foundation "
                    + "<a>http://www.apache.org</a> licensed under Apache License 2.0.  HSQLDB is licensed under BSD "
                    + "license.  JDIC is licensed by Sun Microsystems, Inc under the LGPL license.  "
                    + "WireZap also contains BeanShell, which is licensed under LGPL.  The Copyrights of these softwares "
                    + "belong to their respective owners.</p></body></html>";

    /** The WireZap project page. */
    static final String HOMEPAGE_URL = "https://github.com/YurilLAB/WireZap";

    /**
     * WireZap's copyright line, from its first year to {@code year}: "Copyright (C) 2026 The
     * WireZap Development Team" in 2026, "Copyright (C) 2026-2027 ..." from 2027.
     */
    static String copyright(int year) {
        String years = year > FIRST_YEAR ? FIRST_YEAR + "-" + year : Integer.toString(FIRST_YEAR);
        return "Copyright (C) " + years + " The WireZap Development Team";
    }

    /** Constructs an {@code AboutPanel}. */
    public AboutPanel() {
        this(DesktopUtils::openUrlInBrowser);
    }

    /**
     * Constructs an {@code AboutPanel} whose homepage link uses the given browser.
     *
     * @param browser opens a URL and returns whether it succeeded
     */
    AboutPanel(Predicate<String> browser) {
        super(new GridBagLayout(), true);

        GridBagConstraints gbcOtherCopyright = new GridBagConstraints();
        GridBagConstraints gbcCopyrightDetail = new GridBagConstraints();
        GridBagConstraints gbcDisclaimer = new GridBagConstraints();
        GridBagConstraints gbcHomepage = new GridBagConstraints();
        GridBagConstraints gbcCopyright = new GridBagConstraints();
        GridBagConstraints gbcVersion = new GridBagConstraints();
        GridBagConstraints gbcBrandLogo = new GridBagConstraints();

        Color backgroundColor = new Color(UIManager.getColor("TextField.background").getRGB());
        this.setBackground(backgroundColor);
        this.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createEtchedBorder(javax.swing.border.EtchedBorder.RAISED),
                        BorderFactory.createEmptyBorder(0, 0, 6, 0)));

        JLabel lblDisclaimer = new ZapHtmlLabel();
        JLabel lblCopyright = new JLabel();
        JLabel lblOtherCopyright = new ZapHtmlLabel();
        JLabel lblVersion = new JLabel();
        JLabel lblCopyrightDetail = new ZapHtmlLabel();
        JLabel lblBrandLogo = new JLabel();
        JXHyperlink lblHomepage = new JXHyperlink();

        String name = Constant.messages.getString("wirezap.desktop.name");
        lblDisclaimer.setText(
                "<html><body><p>Disclaimer: You should only use this software to test "
                        + "the security of your own web application or those you are authorized to do so.  "
                        + "The authors of this product take no responsibility for any problems in relation to "
                        + "running "
                        + name
                        + " against any applications or machines.<p></body></html>");
        // lblDisclaimer.setFont(FontUtils.getFont(FontUtils.Size.smaller));
        lblDisclaimer.setName("lblDisclaimer");
        lblDisclaimer.setBackground(backgroundColor);

        // The WireZap wordmark and its upstream credit, as on the splash screen.
        lblBrandLogo.setIcon(new WireZapLogoIcon());
        lblBrandLogo.getAccessibleContext().setAccessibleName(name);
        lblBrandLogo.setName("lblBrandLogo");
        JLabel lblBasedOn = new JLabel(Constant.messages.getString("wirezap.desktop.basedon"));
        lblBasedOn.setFont(
                FontUtils.getFont(FontUtils.getQuicksandBoldFont(), FontUtils.Size.larger));
        lblBasedOn.setName("lblBasedOn");

        lblCopyrightDetail.setText(LICENSE_DETAIL);
        // lblCopyrightDetail.setFont(FontUtils.getFont(FontUtils.Size.smaller));
        lblCopyrightDetail.setName("lblCopyrightDetail");
        lblCopyrightDetail.setBackground(backgroundColor);

        lblVersion.setText("Version " + Constant.getProductVersion());
        lblVersion.setFont(FontUtils.getFont(FontUtils.Size.larger));
        lblVersion.setName("lblVersion");
        lblVersion.setBackground(backgroundColor);

        lblHomepage.setText(HOMEPAGE_URL);
        lblHomepage.setName("lblHomepage");
        lblHomepage.setToolTipText(Constant.messages.getString("wirezap.desktop.homepage.tooltip"));
        lblHomepage.addActionListener(event -> browser.test(HOMEPAGE_URL));

        lblOtherCopyright.setText(OTHER_LICENSE);
        lblOtherCopyright.setFont(FontUtils.getFont(FontUtils.Size.smaller));
        lblOtherCopyright.setName("lblOtherCopyright");
        lblOtherCopyright.setBackground(backgroundColor);

        lblCopyright.setText(copyright(Calendar.getInstance().get(Calendar.YEAR)));
        lblCopyright.setName("lblCopyright");
        lblCopyright.setBackground(backgroundColor);

        gbcBrandLogo.gridx = 1;
        gbcBrandLogo.gridy = 0;
        gbcBrandLogo.ipadx = 0;
        gbcBrandLogo.ipady = 0;
        gbcBrandLogo.anchor = GridBagConstraints.NORTHWEST;
        gbcBrandLogo.insets = new Insets(2, 5, 0, 5);

        GridBagConstraints gbcBasedOn = new GridBagConstraints();
        gbcBasedOn.gridx = 1;
        gbcBasedOn.gridy = 1;
        gbcBasedOn.anchor = GridBagConstraints.NORTHWEST;
        gbcBasedOn.insets = new Insets(0, 5, 4, 5);

        gbcVersion.gridx = 1;
        gbcVersion.gridy = 2;
        gbcVersion.ipadx = 0;
        gbcVersion.ipady = 0;
        gbcVersion.anchor = GridBagConstraints.NORTHWEST;
        gbcVersion.insets = new Insets(0, 5, 0, 5);

        gbcCopyright.gridx = 1;
        gbcCopyright.fill = GridBagConstraints.HORIZONTAL;
        gbcCopyright.weightx = 1.0D;
        gbcCopyright.gridy = 3;
        gbcCopyright.ipadx = 0;
        gbcCopyright.ipady = 0;
        gbcCopyright.insets = new Insets(2, 5, 2, 5);
        gbcCopyright.anchor = GridBagConstraints.NORTHWEST;

        gbcHomepage.gridx = 0;
        gbcHomepage.gridy = 4;
        gbcHomepage.ipady = 0;
        gbcHomepage.ipadx = 0;
        gbcHomepage.anchor = GridBagConstraints.NORTHWEST;
        // Keep the link's clickable area to its text.
        gbcHomepage.fill = GridBagConstraints.NONE;
        gbcHomepage.gridwidth = 2;
        gbcHomepage.insets = new Insets(3, 5, 5, 10);
        gbcHomepage.anchor = GridBagConstraints.NORTHWEST;

        gbcDisclaimer.gridx = 0;
        gbcDisclaimer.gridy = 5;
        gbcDisclaimer.ipadx = 0;
        gbcDisclaimer.ipady = 0;
        gbcDisclaimer.anchor = GridBagConstraints.NORTHWEST;
        gbcDisclaimer.fill = GridBagConstraints.HORIZONTAL;
        gbcDisclaimer.insets = new Insets(2, 5, 2, 5);
        gbcDisclaimer.weightx = 1.0D;
        gbcDisclaimer.gridwidth = 2;

        gbcCopyrightDetail.gridx = 0;
        gbcCopyrightDetail.gridy = 6;
        gbcCopyrightDetail.ipadx = 0;
        gbcCopyrightDetail.ipady = 0;
        gbcCopyrightDetail.insets = new Insets(2, 5, 2, 5);
        gbcCopyrightDetail.weightx = 1.0D;
        gbcCopyrightDetail.gridwidth = 2;
        gbcCopyrightDetail.anchor = GridBagConstraints.NORTHWEST;
        gbcCopyrightDetail.fill = GridBagConstraints.HORIZONTAL;

        gbcOtherCopyright.gridx = 0;
        gbcOtherCopyright.gridy = 7;
        gbcOtherCopyright.ipadx = 0;
        gbcOtherCopyright.ipady = 0;
        gbcOtherCopyright.fill = GridBagConstraints.HORIZONTAL;
        gbcOtherCopyright.anchor = GridBagConstraints.NORTHWEST;
        gbcOtherCopyright.gridwidth = 2;
        gbcOtherCopyright.insets = new Insets(2, 5, 2, 5);

        this.add(lblBrandLogo, gbcBrandLogo);
        this.add(lblBasedOn, gbcBasedOn);
        this.add(lblVersion, gbcVersion);
        this.add(lblCopyright, gbcCopyright);
        this.add(lblHomepage, gbcHomepage);
        this.add(lblDisclaimer, gbcDisclaimer);
        this.add(lblCopyrightDetail, gbcCopyrightDetail);
        this.add(lblOtherCopyright, gbcOtherCopyright);

        // Wrap the paragraphs at the panel's width and give each the height it needs, instead of
        // a fixed panel size that cut off the last paragraph.
        Insets border = getInsets();
        int textWidth = DisplayUtils.getScaledSize(420) - border.left - border.right - 10;
        for (JLabel paragraph : List.of(lblDisclaimer, lblCopyrightDetail, lblOtherCopyright)) {
            fitToWidth(paragraph, textWidth);
        }
    }

    private static void fitToWidth(JLabel label, int width) {
        View view = (View) label.getClientProperty(BasicHTML.propertyKey);
        if (view == null) {
            return;
        }
        view.setSize(width, 0);
        label.setPreferredSize(
                new Dimension(width, (int) Math.ceil(view.getPreferredSpan(View.Y_AXIS))));
    }
}
