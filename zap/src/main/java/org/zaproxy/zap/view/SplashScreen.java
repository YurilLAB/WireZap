/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2011 The ZAP Development Team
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
import java.awt.EventQueue;
import java.awt.Font;
import java.awt.GradientPaint;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Image;
import java.awt.Insets;
import java.awt.LinearGradientPaint;
import java.awt.RenderingHints;
import java.awt.geom.RoundRectangle2D;
import java.awt.image.BaseMultiResolutionImage;
import java.awt.image.BufferedImage;
import java.lang.reflect.InvocationTargetException;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Random;
import java.util.ResourceBundle;
import java.util.function.Consumer;
import javax.swing.BorderFactory;
import javax.swing.ImageIcon;
import javax.swing.JComponent;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JProgressBar;
import javax.swing.JRootPane;
import javax.swing.JScrollBar;
import javax.swing.JScrollPane;
import javax.swing.border.Border;
import javax.swing.plaf.basic.BasicProgressBarUI;
import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.apache.logging.log4j.core.Filter;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.LoggerContext;
import org.apache.logging.log4j.core.StringLayout;
import org.apache.logging.log4j.core.appender.AbstractAppender;
import org.apache.logging.log4j.core.config.Property;
import org.apache.logging.log4j.core.filter.AbstractFilter;
import org.apache.logging.log4j.core.layout.PatternLayout;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.utils.DisplayUtils;
import org.zaproxy.zap.utils.FontUtils;
import org.zaproxy.zap.utils.ZapTextArea;

@SuppressWarnings("serial")
public class SplashScreen extends JFrame {

    private static final String TIPS_PREFIX = "tips";
    private static final String TIPS_TIP_PREFIX = TIPS_PREFIX + ".tip.";
    private static final String WIREZAP_TIP_PREFIX = "wirezap.tip.";

    // The wordmark's teal, light and dark, as on the Quick Start logo.
    private static final Color WORDMARK_LIGHT = new Color(0x175953);
    private static final Color WORDMARK_DARK = new Color(0x8DDFD0);
    private static final Color ACCENT_LIGHT = new Color(0x6A00B8);
    private static final Color ACCENT_DARK = new Color(0xC79BFF);
    private static final Color MUTED_LIGHT = new Color(0x4A6572);
    private static final Color MUTED_DARK = new Color(0xA8B8C2);
    private static final Color EDGE_LIGHT = new Color(0xC9D8E4);
    private static final Color EDGE_DARK = new Color(0x4A4F55);
    private static final Color BACKGROUND_TOP = new Color(0xF7FBFF);
    private static final Color BACKGROUND_BOTTOM = new Color(0xE6F0F7);
    private static final Color LOG_BACKGROUND = new Color(0xF9FCFE);
    private static final Color TRACK_LIGHT = new Color(0xD5E1EA);
    private static final Color TRACK_DARK = new Color(0x5A5F66);
    // From the WireZap icon's W to its lightning Z.
    private static final Color PROGRESS_START = new Color(0x9300F7);
    private static final Color PROGRESS_MIDDLE = new Color(0x1FA58F);
    private static final Color PROGRESS_END = new Color(0x48E400);

    private static final Logger LOGGER = LogManager.getLogger(SplashScreen.class);

    private static final long serialVersionUID = 1L;

    private JScrollPane logScrollPane = null;
    private JScrollPane tipsScrollPane = null;
    private JProgressBar loadProgressBar = null;
    private ZapTextArea logPanel = null;
    private ZapTextArea tipsPanel = null;

    // Tips and Tricks related variables
    private List<String> tipsAndTricks = null;
    private final Random random = new Random();
    private boolean tipsLoaded = false;
    private double currentPerc;
    private SplashScreenAppender splashScreenAppender;

    /**
     * Creates a root pane whose layered pane screen readers skip, so they do not say "layered pane"
     * when focus enters the window.
     */
    @Override
    protected JRootPane createRootPane() {
        return new QuietRootPane();
    }

    public SplashScreen() {
        super();

        setSize(DisplayUtils.getScaledDimension(430, 430));
        setLocationRelativeTo(null);
        String name = Constant.messages.getString("wirezap.desktop.name");
        setTitle(name);
        setIconImages(DisplayUtils.getZapIconImages());

        boolean dark = DisplayUtils.isDarkLookAndFeel();
        JPanel panel =
                new JPanel(new GridBagLayout()) {
                    private static final long serialVersionUID = 1L;

                    @Override
                    protected void paintComponent(Graphics g) {
                        if (DisplayUtils.isDarkLookAndFeel()) {
                            super.paintComponent(g);
                            return;
                        }
                        // A soft wash from the top, in the laptop artwork's pale blue.
                        Graphics2D g2 = (Graphics2D) g.create();
                        try {
                            g2.setPaint(
                                    new GradientPaint(
                                            0,
                                            0,
                                            BACKGROUND_TOP,
                                            0,
                                            getHeight(),
                                            BACKGROUND_BOTTOM));
                            g2.fillRect(0, 0, getWidth(), getHeight());
                        } finally {
                            g2.dispose();
                        }
                    }
                };
        panel.setPreferredSize(DisplayUtils.getScaledDimension(430, 430));

        Border margin = BorderFactory.createMatteBorder(1, 1, 1, 1, edge(dark));
        Border padding = BorderFactory.createEmptyBorder(4, 8, 8, 8);
        panel.setBorder(BorderFactory.createCompoundBorder(margin, padding));

        JLabel lblVersion = new JLabel();
        JLabel lblProgramName = new JLabel();
        JLabel lblProgramSubHead = new JLabel();

        lblProgramName.setText(name);
        lblProgramName.setFont(
                FontUtils.getFont(FontUtils.getQuicksandBoldFont(), FontUtils.Size.much_larger));
        lblProgramName.setForeground(dark ? WORDMARK_DARK : WORDMARK_LIGHT);
        lblProgramName.setVisible(true);
        lblProgramName.setName("lblProgramName");

        lblProgramSubHead.setText(Constant.messages.getString("wirezap.desktop.basedon"));
        lblProgramSubHead.setFont(
                FontUtils.getFont(FontUtils.getQuicksandBoldFont(), FontUtils.Size.larger));
        lblProgramSubHead.setForeground(muted(dark));
        lblProgramSubHead.setName("lblProgramSubHead");

        lblVersion.setText(
                Constant.messages.getString(
                        "wirezap.splash.version", Constant.getProductVersion()));
        lblVersion.setFont(
                FontUtils.getFont(FontUtils.getQuicksandBoldFont(), FontUtils.Size.standard));
        lblVersion.setForeground(muted(dark));
        lblVersion.setName("lblVersion");

        // ProgramName is at the beginning of the panel (0,0)
        panel.add(
                lblProgramName,
                LayoutHelper.getGBC(0, 0, 1, 1, DisplayUtils.getScaledInsets(40, 30, 0, 1)));
        // SubHead & Version is +8 horizontally respect to the other components
        panel.add(
                lblProgramSubHead,
                LayoutHelper.getGBC(0, 1, 1, 1, DisplayUtils.getScaledInsets(0, 30, 0, 1)));
        panel.add(
                lblVersion,
                LayoutHelper.getGBC(0, 2, 1, 1, DisplayUtils.getScaledInsets(0, 30, 0, 1)));
        // Progress bar (height 12) is +56 and then +24
        // vertically respect the other elements (tot + 92)
        panel.add(
                getLoadingJProgressBar(),
                LayoutHelper.getGBC(
                        0,
                        3,
                        1,
                        1.0,
                        0.0,
                        GridBagConstraints.HORIZONTAL,
                        DisplayUtils.getScaledInsets(20, 30, 64, 4)));

        panel.add(
                new JLabel(createSplashScreenImage()),
                LayoutHelper.getGBC(1, 0, 1, 4, 0.0, DisplayUtils.getScaledInsets(0, 0, 0, 15)));

        // Panels should be with different heights for a good view
        panel.add(getTipsJScrollPane(), LayoutHelper.getGBC(0, 4, 2, 1.0, 1.0));
        panel.add(
                getLogJScrollPane(),
                LayoutHelper.getGBC(
                        0,
                        5,
                        2,
                        1.0,
                        0.5,
                        GridBagConstraints.BOTH,
                        DisplayUtils.getScaledInsets(6, 0, 0, 0)));

        setContentPane(panel);
        this.pack();

        splashScreenAppender = new SplashScreenAppender(this::appendMsg);
        LoggerContext.getContext()
                .getConfiguration()
                .getRootLogger()
                .addAppender(splashScreenAppender, null, null);

        setVisible(true);
    }

    static ImageIcon createSplashScreenImage() {
        Image laptop =
                new ImageIcon(SplashScreen.class.getResource("/resource/zap-splash-screen.png"))
                        .getImage();
        return new ImageIcon(
                new BaseMultiResolutionImage(renderLaptop(laptop, 1), renderLaptop(laptop, 2)),
                Constant.getProductName());
    }

    private static BufferedImage renderLaptop(Image laptop, int scale) {
        // Preserve the original 143 x 216 layout. The laptop display occupies the lower third.
        int width = DisplayUtils.getScaledSize(143) * scale;
        int height = DisplayUtils.getScaledSize(216) * scale;
        var image = new BufferedImage(width, height, BufferedImage.TYPE_INT_ARGB);
        Graphics2D g = image.createGraphics();
        try {
            g.setColor(Color.WHITE);
            g.fillRect(width * 15 / 100, height * 48 / 100, width * 70 / 100, height * 33 / 100);
            Image frame = laptop.getScaledInstance(width, height, Image.SCALE_AREA_AVERAGING);
            g.drawImage(new ImageIcon(frame).getImage(), 0, 0, null);
            int logoHeight = height * 26 / 100;
            WireZapLogoIcon.drawWordmark(
                    g, (width - 3 * logoHeight) / 2, height * 51 / 100, logoHeight);
        } finally {
            g.dispose();
        }
        return image;
    }

    /**
     * Set the completion percentage value
     *
     * @param percentage the percentage of completion
     */
    public void setLoadingCompletion(double percentage) {
        currentPerc = percentage;
        updateLoadingJProgressBar();
    }

    public void addLoadingCompletion(double value) {
        currentPerc += value;
        updateLoadingJProgressBar();
    }

    private void updateLoadingJProgressBar() {
        if (!EventQueue.isDispatchThread()) {
            try {
                EventQueue.invokeAndWait(
                        new Runnable() {

                            @Override
                            public void run() {
                                updateLoadingJProgressBar();
                            }
                        });
            } catch (InvocationTargetException e) {
                LOGGER.error("Failed to update progress bar: ", e);
            } catch (InterruptedException ignore) {
            }
            return;
        }

        if (currentPerc > 100) {
            currentPerc = 100;

        } else if (currentPerc < 0) {
            currentPerc = 0;
        }

        getLoadingJProgressBar().setValue((int) currentPerc);
    }

    private JProgressBar getLoadingJProgressBar() {
        if (loadProgressBar == null) {
            loadProgressBar = new JProgressBar();
            loadProgressBar.setPreferredSize(DisplayUtils.getScaledDimension(100, 8));
            loadProgressBar.setMinimum(0);
            loadProgressBar.setMaximum(100);
            loadProgressBar.setValue(50);
            loadProgressBar.setBorder(BorderFactory.createEmptyBorder());
            loadProgressBar.setOpaque(false);
            loadProgressBar.setUI(new CustomProgressBarUI());
            loadProgressBar.setForeground(PROGRESS_START);
            loadProgressBar.setName("wirezap.splash.progress");
            setLoadingCompletion(0.0D);
        }

        return loadProgressBar;
    }

    private JScrollPane getLogJScrollPane() {
        if (logScrollPane == null) {
            logScrollPane = new JScrollPane();
            logScrollPane.setViewportView(getLogPanel());
            logScrollPane.setBorder(card(DisplayUtils.isDarkLookAndFeel()));
        }

        return logScrollPane;
    }

    private JScrollPane getTipsJScrollPane() {
        if (tipsScrollPane == null) {
            tipsScrollPane = new JScrollPane();
            tipsScrollPane.setViewportView(getTipsPanel());
            boolean dark = DisplayUtils.isDarkLookAndFeel();
            tipsScrollPane.setBorder(card(dark));
            // A heading that stays put above the tip, whatever its length.
            var heading =
                    new JLabel(Constant.messages.getString("start.splash.tips.title").strip());
            heading.setName("wirezap.splash.tips.heading");
            heading.setFont(heading.getFont().deriveFont(Font.BOLD));
            heading.setForeground(dark ? ACCENT_DARK : ACCENT_LIGHT);
            heading.setBorder(BorderFactory.createEmptyBorder(8, 10, 2, 10));
            heading.setOpaque(true);
            heading.setBackground(getTipsPanel().getBackground());
            tipsScrollPane.setColumnHeaderView(heading);
        }

        return tipsScrollPane;
    }

    private ZapTextArea getLogPanel() {
        if (logPanel == null) {
            logPanel = new ZapTextArea();
            logPanel.setEditable(false);
            logPanel.setLineWrap(true);
            logPanel.setName("");
            logPanel.setFont(FontUtils.getFont(FontUtils.Size.smaller));
            logPanel.setForeground(muted(DisplayUtils.isDarkLookAndFeel()));
            logPanel.setMargin(new Insets(6, 10, 6, 10));
            if (!DisplayUtils.isDarkLookAndFeel()) {
                logPanel.setBackground(LOG_BACKGROUND);
            }

            logPanel.append(Constant.messages.getString("start.splash.start"));
        }

        return logPanel;
    }

    private ZapTextArea getTipsPanel() {
        if (tipsPanel == null) {
            tipsPanel = new ZapTextArea();
            tipsPanel.setEditable(false);
            tipsPanel.setLineWrap(true);
            tipsPanel.setWrapStyleWord(true);
            tipsPanel.setName("");
            tipsPanel.setMargin(new Insets(2, 10, 8, 10));
            // Read-only text: keep it focusable for screen readers, without a blinking cursor.
            tipsPanel.setCaret(
                    new javax.swing.text.DefaultCaret() {
                        private static final long serialVersionUID = 1L;

                        @Override
                        public void paint(Graphics g) {
                            // No cursor.
                        }
                    });
            if (!DisplayUtils.isDarkLookAndFeel()) {
                tipsPanel.setBackground(Color.WHITE);
            }

            tipsPanel.append(Constant.messages.getString("start.splash.tips.loading"));

            displayRandomTip();
        }
        return tipsPanel;
    }

    private void displayRandomTip() {
        if (tipsLoaded || this.getTipsAndTricks() == null) {
            // Already shown or not loaded yet
            return;
        }

        if (this.getTipsAndTricks().isEmpty() && wireZapTips().isEmpty()) {
            // No tips :(
            this.getTipsPanel().setText(Constant.messages.getString("start.splash.tips.none"));
            this.tipsLoaded = true;
            return;
        }

        // The heading above the tip says what it is.
        this.getTipsPanel().setText(this.getRandomTip());
        this.getTipsPanel().setCaretPosition(0);
        this.tipsLoaded = true;
    }

    /** Close current splash screen */
    public void close() {
        splashScreenAppender.stop();
        LoggerContext.getContext()
                .getConfiguration()
                .getRootLogger()
                .removeAppender(splashScreenAppender.getName());
        dispose();
    }

    /**
     * Append a message to the output window of this splash screen
     *
     * @param msg the message that should be appended
     */
    public void appendMsg(final String msg) {
        if (!EventQueue.isDispatchThread()) {
            try {
                EventQueue.invokeAndWait(
                        new Runnable() {

                            @Override
                            public void run() {
                                appendMsg(msg);
                            }
                        });
            } catch (InvocationTargetException e) {
                LOGGER.error("Failed to append message: ", e);
            } catch (InterruptedException ignore) {
            }
            return;
        }

        displayRandomTip();
        getLogPanel().append(msg);
        JScrollBar vertical = getLogJScrollPane().getVerticalScrollBar();
        vertical.setValue(vertical.getMaximum());
    }

    static class SplashScreenAppender extends AbstractAppender {

        private static final Property[] NO_PROPERTIES = {};

        private final Consumer<String> logConsumer;

        SplashScreenAppender(Consumer<String> logConsumer) {
            super(
                    "ZAP-SplashScreenAppender",
                    new LevelFilter(),
                    PatternLayout.newBuilder().setPattern("%p: %m%n").build(),
                    true,
                    NO_PROPERTIES);
            this.logConsumer = logConsumer;
            start();
        }

        @Override
        public void append(LogEvent event) {
            logConsumer.accept(((StringLayout) getLayout()).toSerializable(event));
        }

        private static class LevelFilter extends AbstractFilter {

            @Override
            public Filter.Result filter(LogEvent event) {
                Level level = event.getLevel();
                return level == Level.INFO || level == Level.ERROR ? Result.ACCEPT : Result.DENY;
            }
        }
    }

    private List<String> getTipsAndTricks() {
        if (tipsAndTricks == null) {
            // Need to load them in
            ResourceBundle rb = Constant.messages.getMessageBundle(TIPS_PREFIX);
            if (rb == null) {
                return null;
            }

            tipsAndTricks = new ArrayList<>();
            Enumeration<String> enm = rb.getKeys();
            while (enm.hasMoreElements()) {
                String key = enm.nextElement();
                if (key.startsWith(TIPS_TIP_PREFIX)) {
                    tipsAndTricks.add(rb.getString(key));
                }
            }
        }

        return this.tipsAndTricks;
    }

    /** Half the time, one of WireZap's own tips (wirezap.tip.*) rather than one of the add-on's. */
    private String getRandomTip() {
        List<String> ours = wireZapTips();
        List<String> all = this.getTipsAndTricks();
        if (!ours.isEmpty() && (all.isEmpty() || random.nextBoolean())) {
            return ours.get(random.nextInt(ours.size()));
        }
        return all.get(random.nextInt(all.size()));
    }

    /** WireZap's own tips, from the core messages. */
    static List<String> wireZapTips() {
        List<String> tips = new ArrayList<>();
        ResourceBundle core = Constant.messages.getCoreResourceBundle();
        for (String key : core.keySet()) {
            if (key.startsWith(WIREZAP_TIP_PREFIX)) {
                tips.add(core.getString(key));
            }
        }
        java.util.Collections.sort(tips);
        return tips;
    }

    private static Border card(boolean dark) {
        return BorderFactory.createLineBorder(edge(dark));
    }

    private static Color edge(boolean dark) {
        return dark ? EDGE_DARK : EDGE_LIGHT;
    }

    private static Color muted(boolean dark) {
        return dark ? MUTED_DARK : MUTED_LIGHT;
    }

    public class CustomProgressBarUI extends BasicProgressBarUI {
        // Based on
        // www.java2s.com/Tutorials/Java/Swing_How_to/JProgressBar/Change_Progress_Bar_color_using_BasicProgressBarUI.htm

        public CustomProgressBarUI() {
            super();
        }

        @Override
        public void paintDeterminate(Graphics g, JComponent c) {
            if (!(g instanceof Graphics2D)) {
                return;
            }
            Insets b = progressBar.getInsets(); // area for border
            int barRectWidth = progressBar.getWidth() - (b.right + b.left);
            int barRectHeight = progressBar.getHeight() - (b.top + b.bottom);
            if (barRectWidth <= 0 || barRectHeight <= 0) {
                return;
            }
            int amountFull = getAmountFull(b, barRectWidth, barRectHeight);

            if (progressBar.getOrientation() == JProgressBar.HORIZONTAL) {
                // A rounded track, filled from WireZap purple towards the bolt's green.
                Graphics2D g2 = (Graphics2D) g.create();
                try {
                    g2.setRenderingHint(
                            RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                    float arc = barRectHeight;
                    g2.setColor(DisplayUtils.isDarkLookAndFeel() ? TRACK_DARK : TRACK_LIGHT);
                    g2.fill(
                            new RoundRectangle2D.Float(
                                    b.left, b.top, barRectWidth, barRectHeight, arc, arc));
                    if (amountFull > 0) {
                        // Through teal, so the middle stays bright rather than turning grey.
                        g2.setPaint(
                                new LinearGradientPaint(
                                        b.left,
                                        0,
                                        b.left + Math.max(1, barRectWidth),
                                        0,
                                        new float[] {0f, 0.55f, 1f},
                                        new Color[] {
                                            PROGRESS_START, PROGRESS_MIDDLE, PROGRESS_END
                                        }));
                        g2.fill(
                                new RoundRectangle2D.Float(
                                        b.left,
                                        b.top,
                                        Math.max(amountFull, barRectHeight),
                                        barRectHeight,
                                        arc,
                                        arc));
                    }
                } finally {
                    g2.dispose();
                }

            } else { // VERTICAL

            }
            if (progressBar.isStringPainted()) {
                paintString(g, b.left, b.top, barRectWidth, barRectHeight, amountFull, b);
            }
        }
    }
}
