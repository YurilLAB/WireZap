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
package org.zaproxy.zap.extension.adaptivespider;

import java.util.function.Consumer;
import org.zaproxy.zap.extension.adaptivespider.crawl.Crawler;
import org.zaproxy.zap.model.GenericScanner2;

/** One Adaptive Spider scan: a {@link Crawler} run on its own thread. */
public class AdaptiveSpiderScan implements GenericScanner2 {

    /** The scan states reported by the API. */
    public enum State {
        RUNNING,
        PAUSED,
        FINISHED,
        STOPPED
    }

    private final Crawler crawler;
    private final String startUrl;
    private final Consumer<AdaptiveSpiderScan> onEnd;
    private volatile int scanId;
    private volatile String displayName;
    private volatile boolean started;
    private volatile boolean stopped;
    private Thread thread;

    AdaptiveSpiderScan(Crawler crawler, String startUrl, Consumer<AdaptiveSpiderScan> onEnd) {
        this.crawler = crawler;
        this.startUrl = startUrl;
        this.onEnd = onEnd;
    }

    synchronized void start() {
        if (thread != null) {
            return;
        }
        started = true;
        thread = new Thread(this, "ZAP-AdaptiveSpider-" + scanId);
        thread.setDaemon(true);
        thread.start();
    }

    @Override
    public void run() {
        try {
            crawler.run();
        } finally {
            if (onEnd != null) {
                onEnd.accept(this);
            }
        }
    }

    public Crawler getCrawler() {
        return crawler;
    }

    public String getStartUrl() {
        return startUrl;
    }

    public State getState() {
        if (crawler.isFinished()) {
            return crawler.getStopReason() == Crawler.StopReason.STOPPED
                    ? State.STOPPED
                    : State.FINISHED;
        }
        return crawler.isPaused() ? State.PAUSED : State.RUNNING;
    }

    @Override
    public void setScanId(int id) {
        this.scanId = id;
    }

    @Override
    public int getScanId() {
        return scanId;
    }

    @Override
    public void setDisplayName(String name) {
        this.displayName = name;
    }

    @Override
    public String getDisplayName() {
        return displayName;
    }

    @Override
    public void stopScan() {
        stopped = true;
        crawler.stop();
    }

    /**
     * Whether the scan no longer runs: stopped by the user, or ended by itself (as the other scans
     * of the desktop report it, so the tab turns its Stop and Pause buttons off).
     */
    @Override
    public boolean isStopped() {
        return stopped
                || crawler.getStopReason() == Crawler.StopReason.STOPPED
                || (started && crawler.isFinished());
    }

    @Override
    public int getProgress() {
        return crawler.getProgress();
    }

    @Override
    public int getMaximum() {
        return 100;
    }

    @Override
    public void pauseScan() {
        crawler.pause();
    }

    @Override
    public void resumeScan() {
        crawler.resume();
    }

    @Override
    public boolean isPaused() {
        return crawler.isPaused() && !crawler.isFinished();
    }

    @Override
    public boolean isRunning() {
        return started && !crawler.isFinished();
    }
}
