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

import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import org.zaproxy.zap.model.ScanController;
import org.zaproxy.zap.model.Target;
import org.zaproxy.zap.users.User;

/** Keeps the Adaptive Spider scans. Scans start only through {@link #start}. */
public class AdaptiveSpiderController implements ScanController<AdaptiveSpiderScan> {

    private final Function<ScanRequest, AdaptiveSpiderScan> factory;
    private final Map<Integer, AdaptiveSpiderScan> scans = new LinkedHashMap<>();
    private int nextId;

    AdaptiveSpiderController(Function<ScanRequest, AdaptiveSpiderScan> factory) {
        this.factory = factory;
    }

    /** Starts a scan; the request is the first context-specific object. */
    @Override
    public int startScan(
            String displayName, Target target, User user, Object[] contextSpecificObjects) {
        if (contextSpecificObjects == null
                || contextSpecificObjects.length == 0
                || !(contextSpecificObjects[0] instanceof ScanRequest)) {
            throw new IllegalArgumentException("A ScanRequest is required.");
        }
        return start(displayName, (ScanRequest) contextSpecificObjects[0]);
    }

    /** Builds and starts a scan; returns its id. */
    public int start(String displayName, ScanRequest request) {
        AdaptiveSpiderScan scan = factory.apply(request);
        synchronized (scans) {
            int id = nextId++;
            scan.setScanId(id);
            scan.setDisplayName(displayName);
            scans.put(id, scan);
        }
        scan.start();
        return scan.getScanId();
    }

    @Override
    public List<AdaptiveSpiderScan> getAllScans() {
        synchronized (scans) {
            return new ArrayList<>(scans.values());
        }
    }

    @Override
    public List<AdaptiveSpiderScan> getActiveScans() {
        List<AdaptiveSpiderScan> active = new ArrayList<>();
        for (AdaptiveSpiderScan s : getAllScans()) {
            if (s.isRunning()) {
                active.add(s);
            }
        }
        return active;
    }

    @Override
    public AdaptiveSpiderScan getScan(int id) {
        synchronized (scans) {
            return scans.get(id);
        }
    }

    @Override
    public void stopScan(int id) {
        AdaptiveSpiderScan s = getScan(id);
        if (s != null) {
            s.stopScan();
        }
    }

    @Override
    public void stopAllScans() {
        getAllScans().forEach(AdaptiveSpiderScan::stopScan);
    }

    @Override
    public void pauseScan(int id) {
        AdaptiveSpiderScan s = getScan(id);
        if (s != null) {
            s.pauseScan();
        }
    }

    @Override
    public void pauseAllScans() {
        getAllScans().forEach(AdaptiveSpiderScan::pauseScan);
    }

    @Override
    public void resumeScan(int id) {
        AdaptiveSpiderScan s = getScan(id);
        if (s != null) {
            s.resumeScan();
        }
    }

    @Override
    public void resumeAllScans() {
        getAllScans().forEach(AdaptiveSpiderScan::resumeScan);
    }

    /** Stops the scan if running and forgets it. */
    @Override
    public AdaptiveSpiderScan removeScan(int id) {
        AdaptiveSpiderScan s;
        synchronized (scans) {
            s = scans.remove(id);
        }
        if (s != null) {
            s.stopScan();
        }
        return s;
    }

    @Override
    public int removeAllScans() {
        List<AdaptiveSpiderScan> all;
        synchronized (scans) {
            all = new ArrayList<>(scans.values());
            scans.clear();
        }
        all.forEach(AdaptiveSpiderScan::stopScan);
        return all.size();
    }

    @Override
    public int removeFinishedScans() {
        int n = 0;
        synchronized (scans) {
            for (Iterator<AdaptiveSpiderScan> it = scans.values().iterator(); it.hasNext(); ) {
                if (!it.next().isRunning()) {
                    it.remove();
                    n++;
                }
            }
        }
        return n;
    }

    @Override
    public AdaptiveSpiderScan getLastScan() {
        synchronized (scans) {
            AdaptiveSpiderScan last = null;
            for (AdaptiveSpiderScan s : scans.values()) {
                last = s;
            }
            return last;
        }
    }
}
