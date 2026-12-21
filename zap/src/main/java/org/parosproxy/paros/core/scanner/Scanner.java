/*
 *
 * Paros and its related class files.
 *
 * Paros is an HTTP/HTTPS proxy for assessing web application security.
 * Copyright (C) 2003-2004 Chinotec Technologies Company
 * Changes made for WireZap are copyright The WireZap Development Team.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the Clarified Artistic License
 * as published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * Clarified Artistic License for more details.
 *
 * You should have received a copy of the Clarified Artistic License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place - Suite 330, Boston, MA  02111-1307, USA.
 */
// ZAP: 2011/05/15 Support for exclusions
// ZAP: 2012/04/25 Added @Override annotation to the appropriate method and removed
// unnecessary casts.
// ZAP: 2012/05/04 Catch CloneNotSupportedException whenever an Uri is cloned,
// 		as introduced with version 3.1 of HttpClient
// ZAP: 2012/07/30 Issue 43: Added support for Scope
// ZAP: 2013/01/19 Issue 460 Add support for a scan progress dialog
// ZAP: 2013/03/03 Issue 546: Remove all template Javadoc comments
// ZAP: 2014/02/21 Issue 1043: Custom active scan dialog
// ZAP: 2014/06/23 Issue 1151: Active Scan in Scope finishes before scanning all
// messages in scope if multiple domains available
// ZAP: 2014/06/23 Issue 1242: Active scanner might use outdated policy settings
// ZAP: 2014/07/07 Issue 389: Enable technology scope for scanners
// ZAP: 2014/10/24 Issue 1378: Revamp active scan panel
// ZAP: 2014/10/25 Issue 1062: Made the scanner load all scannerhooks from the extensionloader
// ZAP: 2014/11/19 Issue 1412: Manage scan policies
// ZAP: 2015/02/18 Issue 1062: Tidied up extension hooks
// ZAP: 2015/04/02 Issue 1582: Low memory option
// ZAP: 2015/10/21 Issue 1576: Removed SiteNode cast no longer needed
// ZAP: 2015/12/14 Prevent scans from becoming in undefined state
// ZAP: 2016/07/12 Do not allow techSet to be null
// ZAP: 2016/07/01 Issue 2647 Support a/pscan rule configuration
// ZAP: 2016/11/14 Restore and deprecate old constructor, to keep binary compatibility
// ZAP: 2017/06/29 Remove code duplication in scan()
// ZAP: 2018/02/09 Check also its excluded URLs when scanning a context (Issue 4368).
// ZAP: 2018/04/19 Added support for publishing events
// ZAP: 2019/06/01 Normalise line endings.
// ZAP: 2019/06/05 Normalise format/style.
// ZAP: 2019/11/09 Ability to filter to active scan (Issue 5278)
// ZAP: 2020/05/19 simplifying duplicate HostProcess for readability
// ZAP: 2020/09/23 Add functionality for custom error pages handling (Issue 9).
// ZAP: 2020/11/17 Use new TechSet#getAllTech().
// ZAP: 2020/11/26 Use Log4j 2 classes for logging.
// ZAP: 2021/05/14 Remove redundant type arguments.
// ZAP: 2022/04/23 Use new HttpSender constructor.
// ZAP: 2022/05/20 Address deprecation warnings with ConnectionParam.
// ZAP: 2022/06/09 Name the threads.
// ZAP: 2022/09/21 Use format specifiers instead of concatenation when logging.
// ZAP: 2023/01/10 Tidy up logger.
// ZAP: 2023/05/30 Stop HostProcess to stop the Analyser.
// ZAP: 2024/11/20 Include ID of the scan in relevant log messages.
// ZAP: 2025/11/03 Record stats for built-in policies.
// WireZap: 2026/12/12 Do not start a host once the scan has stopped, and let other threads read
// the host processes while the scanner thread adds to them.
// ZAP: 2025/11/21 From now on we will not be recording changes here as the files have changed so
// much.
package org.parosproxy.paros.core.scanner;

import java.security.InvalidParameterException;
import java.text.DecimalFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Map.Entry;
import java.util.Objects;
import java.util.Set;
import java.util.Vector;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.regex.Pattern;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.common.ThreadPool;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.SiteNode;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.ascan.ActiveScanEventPublisher;
import org.zaproxy.zap.extension.ascan.ScanPolicy;
import org.zaproxy.zap.extension.ascan.filters.ScanFilter;
import org.zaproxy.zap.extension.ruleconfig.RuleConfigParam;
import org.zaproxy.zap.extension.script.ScriptCollection;
import org.zaproxy.zap.model.ScanEventPublisher;
import org.zaproxy.zap.model.StructuralNode;
import org.zaproxy.zap.model.StructuralSiteNode;
import org.zaproxy.zap.model.Target;
import org.zaproxy.zap.model.TechSet;
import org.zaproxy.zap.users.User;
import org.zaproxy.zap.utils.Stats;

public class Scanner implements Runnable {

    public static final String ASCAN_SCAN_STARTED_STATS = "stats.ascan.started";
    public static final String ASCAN_SCAN_STARTED_USER_STATS = "stats.ascan.started.user";
    public static final String ASCAN_SCAN_STOPPED_STATS = "stats.ascan.stopped";
    public static final String ASCAN_SCAN_TIME_STATS = "stats.ascan.time";
    public static final String ASCAN_URLS_STATS = "stats.ascan.urls";
    public static final String ASCAN_RULE_PREFIX = "stats.ascan.";
    public static final String ALERTS_POSTFIX = ".alerts";
    public static final String SKIPPED_POSTFIX = ".skipped";
    public static final String STARTED_POSTFIX = ".started";
    public static final String TIME_POSTFIX = ".time";
    public static final String URLS_POSTFIX = ".urls";

    private static final Logger LOGGER = LogManager.getLogger(Scanner.class);
    private static DecimalFormat decimalFormat = new java.text.DecimalFormat("###0.###");

    private Vector<ScannerListener> listenerList = new Vector<>();

    // ZAP: Added a list of scannerhooks
    private Vector<ScannerHook> hookList = new Vector<>();
    private ScannerParam scannerParam = null;
    private ScanPolicy scanPolicy;
    private RuleConfigParam ruleConfigParam;
    // WireZap: written by the thread that stops the scan, read by the scanner and host threads.
    private volatile boolean isStop = false;
    private ThreadPool pool = null;
    private Target target = null;
    private long startTimeMillis = 0;
    private List<Pattern> excludeUrls = null;
    private volatile List<Pattern> browserExcludeUrls = List.of();
    private boolean justScanInScope = false;
    private boolean scanChildren = true;
    private User user = null;
    private TechSet techSet;
    private Set<ScriptCollection> scriptCollections = new HashSet<>();
    private List<ScanFilter> scanFilters = new ArrayList<>();
    private int id;

    // ZAP: Added scanner pause option
    private boolean pause = false;

    // WireZap: the scanner thread adds host processes while the API, the progress dialog and
    // stop() read the list, so its readers get a snapshot.
    private List<HostProcess> hostProcesses = new CopyOnWriteArrayList<>();

    /**
     * Constructs a {@code Scanner}, with no rules' configurations.
     *
     * @param scannerParam the scanner parameters
     * @param param the connection parameters
     * @param scanPolicy the scan policy
     * @deprecated Use {@link #Scanner(ScannerParam, ScanPolicy, RuleConfigParam)} instead. It will
     *     be removed in a future version.
     */
    @Deprecated
    public Scanner(
            ScannerParam scannerParam,
            org.parosproxy.paros.network.ConnectionParam param,
            ScanPolicy scanPolicy) {
        this(scannerParam, param, scanPolicy, null);
    }

    /**
     * Constructs a {@code Scanner}.
     *
     * @param scannerParam the scanner parameters
     * @param param the connection parameters
     * @param scanPolicy the scan policy
     * @param ruleConfigParam the rules' configurations, might be {@code null}.
     * @since 2.6.0
     * @deprecated (2.12.0) Use {@link #Scanner(ScannerParam, ScanPolicy, RuleConfigParam)} instead.
     */
    @Deprecated
    public Scanner(
            ScannerParam scannerParam,
            org.parosproxy.paros.network.ConnectionParam param,
            ScanPolicy scanPolicy,
            RuleConfigParam ruleConfigParam) {
        this(scannerParam, scanPolicy, ruleConfigParam);
    }

    /**
     * Constructs a {@code Scanner}.
     *
     * @param scannerParam the scanner parameters
     * @param scanPolicy the scan policy
     * @param ruleConfigParam the rules' configurations, might be {@code null}.
     * @since 2.12.0
     */
    public Scanner(
            ScannerParam scannerParam, ScanPolicy scanPolicy, RuleConfigParam ruleConfigParam) {
        this.scannerParam = scannerParam;
        this.scanPolicy = scanPolicy;
        this.ruleConfigParam = ruleConfigParam;
        pool = new ThreadPool(scannerParam.getHostPerScan(), "ZAP-Scanner-");

        // ZAP: Load all scanner hooks from extensionloader.
        Control.getSingleton().getExtensionLoader().hookScannerHook(this);

        techSet = TechSet.getAllTech();
    }

    public void start(SiteNode startNode) {
        this.start(new Target(startNode));
    }

    public void start(Target target) {
        isStop = false;
        LOGGER.info("scanner with ID {} started", id);
        startTimeMillis = System.currentTimeMillis();
        this.target = target;
        Thread thread = new Thread(this);
        thread.setPriority(Thread.NORM_PRIORITY - 2);
        thread.start();
        ActiveScanEventPublisher.publishScanEvent(
                ScanEventPublisher.SCAN_STARTED_EVENT, this.getId(), target, this.user);
        Stats.incCounter(ASCAN_SCAN_STARTED_STATS);
        if (this.user != null) {
            Stats.incCounter(ASCAN_SCAN_STARTED_USER_STATS);
        }
        Stats.incCounter(
                "stats.ascan.started.policy."
                        + (this.scanPolicy.getStatsId() != null
                                ? this.scanPolicy.getStatsId()
                                : "user"));
    }

    public void stop() {
        if (!isStop) {
            LOGGER.info("scanner with ID {} stopped", id);

            isStop = true;
            hostProcesses.stream().forEach(HostProcess::stop);

            ActiveScanEventPublisher.publishScanEvent(
                    ScanEventPublisher.SCAN_STOPPED_EVENT, this.getId());
            Stats.incCounter(ASCAN_SCAN_STOPPED_STATS);
        }
    }

    public void addScannerListener(ScannerListener listener) {
        listenerList.add(listener);
    }

    public void removeScannerListener(ScannerListener listener) {
        listenerList.remove(listener);
    }

    // ZAP: Added functionality to add remove and get the attached scannerhooks to the Scanner.
    public void addScannerHook(ScannerHook scannerHook) {
        hookList.add(scannerHook);
    }

    public void removerScannerHook(ScannerHook scannerHook) {
        hookList.remove(scannerHook);
    }

    protected Vector<ScannerHook> getScannerHooks() {
        return hookList;
    }

    @Override
    public void run() {
        try {
            scan(target);

            //	    while (pool.isAllThreadComplete()) {
            //	        Util.sleep(4000);
            //	    }
            pool.waitAllThreadComplete(0);
        } catch (Exception e) {
            LOGGER.error("An error occurred while active scanning:", e);
        } finally {
            notifyScannerComplete();
        }
    }

    public void scan(Target target) {

        this.setScanChildren(target.isRecurse());
        this.setJustScanInScope(target.isInScopeOnly());

        if (target.getStartNodes() != null) {
            HostProcess hostProcess = null;
            List<StructuralNode> nodes = target.getStartNodes();
            if (nodes.size() == 1 && nodes.get(0).isRoot()) {
                // WireZap: one host process per host, even if the tree holds the host twice.
                List<Entry<String, StructuralNode>> children = new ArrayList<>();
                nodes.get(0)
                        .getChildIterator()
                        .forEachRemaining(
                                child -> children.add(Map.entry(getHostAndPort(child), child)));
                startHostProcesses(children);
            } else {
                // WireZap: in the order of the start nodes, as for the hosts of the root.
                Map<String, HostProcess> processMap = new LinkedHashMap<>();
                for (StructuralNode node : nodes) {
                    // Loop through the nodes creating new HostProcesss's as required
                    String hostAndPort = getHostAndPort(node);
                    hostProcess = processMap.get(hostAndPort);
                    if (hostProcess == null) {
                        hostProcess = createHostProcess(hostAndPort, node);
                        processMap.put(hostAndPort, hostProcess);
                    } else {
                        hostProcess.addStartNode(node);
                    }
                }

                // Now start them all off, each as soon as one of the host threads is free. Hosts
                // beyond the number of host threads were never started before.
                for (Entry<String, HostProcess> pmSet : processMap.entrySet()) {
                    startWhenAHostThreadIsFree(pmSet.getKey(), pmSet.getValue());
                }
            }
        } else if (target.getContext() != null || target.isInScopeOnly()) {
            // TODO need to change for lowmem
            if (Constant.isLowMemoryOptionSet()) {
                throw new InvalidParameterException(
                        "Not yet supported for the low memory option :(");
            }

            List<SiteNode> nodes = Collections.emptyList();
            if (target.isInScopeOnly()) {
                this.justScanInScope = true;
                nodes = Model.getSingleton().getSession().getTopNodesInScopeFromSiteTree();
            } else if (target.getContext() != null) {
                nodes = target.getContext().getTopNodesInContextFromSiteTree();
            }
            // Loop through all of the top nodes containing children
            List<Entry<String, StructuralNode>> topNodes = new ArrayList<>();
            for (SiteNode node : nodes) {
                topNodes.add(Map.entry(getHostAndPort(node), new StructuralSiteNode(node)));
            }
            startHostProcesses(topNodes);
        }
    }

    /**
     * Starts one host process per host and port, in the order the hosts first appear: a host the
     * Sites tree holds twice (two nodes with the same name, from concurrent inserts) is scanned
     * once, from both nodes, not by two host processes that would run every rule twice.
     */
    private void startHostProcesses(List<Entry<String, StructuralNode>> nodes) {
        Map<String, HostProcess> processMap = new LinkedHashMap<>();
        for (Entry<String, StructuralNode> hostAndNode : nodes) {
            String hostAndPort = hostAndNode.getKey();
            StructuralNode node = hostAndNode.getValue();
            HostProcess hostProcess = processMap.get(hostAndPort);
            if (hostProcess == null) {
                processMap.put(hostAndPort, createHostProcess(hostAndPort, node));
            } else {
                LOGGER.warn(
                        "[{}] The Sites tree holds {} more than once: scanned once, from each node.",
                        id,
                        hostAndPort);
                hostProcess.addStartNode(node);
            }
        }
        for (Entry<String, HostProcess> entry : processMap.entrySet()) {
            startWhenAHostThreadIsFree(entry.getKey(), entry.getValue());
        }
    }

    /**
     * WireZap: lists the host process and starts it as soon as a host thread is free, unless the
     * scan stops first. A host is never started once the scan has stopped: {@link #stop()} only
     * reaches the host processes listed when it runs, so one started after it would still send its
     * first requests (the checks of what the site answers for missing pages). The host is listed
     * before the stop flag is read, so either {@code stop()} finds it in the list or this method
     * sees the flag.
     */
    private void startWhenAHostThreadIsFree(String hostAndPort, HostProcess hostProcess) {
        this.hostProcesses.add(hostProcess);
        Thread thread = null;
        while (thread == null && !isStop()) {
            // The flag is read again when a thread is free: the free thread is often the one of
            // the host the stop has just ended.
            thread = pool.getFreeThreadAndRun(hostProcess, 500, this::isStop);
        }
        if (thread != null) {
            notifyHostNewScan(hostAndPort, hostProcess);
        } else {
            hostProcess.stop();
        }
    }

    HostProcess createHostProcess(String hostAndPort, StructuralNode node) {
        HostProcess hostProcess =
                new HostProcess(hostAndPort, this, scannerParam, scanPolicy, ruleConfigParam);
        hostProcess.setStartNode(node);
        hostProcess.setUser(this.user);
        hostProcess.setTechSet(this.techSet);
        hostProcess.setContext(target.getContext());
        return hostProcess;
    }

    public boolean isStop() {

        return isStop;
    }

    private String getHostAndPort(SiteNode node) {
        String result = "";
        SiteNode parent = null;
        if (node == null || node.isRoot()) {
            result = "";
        } else {
            SiteNode curNode = node;
            parent = node.getParent();
            while (!parent.isRoot()) {
                curNode = parent;
                parent = curNode.getParent();
            }
            result = curNode.getNodeName();
        }
        return result;
    }

    private String getHostAndPort(StructuralNode node) {
        String result = "";
        if (node == null || node.isRoot()) {
            result = "";
        } else {
            String url = node.getName();
            int idx = url.indexOf("/", url.indexOf("//") + 2);
            if (idx > 0) {
                result = url.substring(0, idx);
            } else {
                result = url;
            }
        }
        return result;
    }

    void notifyHostComplete(String hostAndPort) {
        for (int i = 0; i < listenerList.size(); i++) {
            // ZAP: Removed unnecessary cast.
            ScannerListener listener = listenerList.get(i);
            listener.hostComplete(this.id, hostAndPort);
        }
    }

    void notifyHostProgress(String hostAndPort, String msg, int percentage) {
        for (int i = 0; i < listenerList.size(); i++) {
            // ZAP: Removed unnecessary cast.
            ScannerListener listener = listenerList.get(i);
            listener.hostProgress(id, hostAndPort, msg, percentage);
        }
    }

    void notifyScannerComplete() {
        long diffTimeMillis = System.currentTimeMillis() - startTimeMillis;
        String diffTimeString = decimalFormat.format(diffTimeMillis / 1000.0) + "s";
        LOGGER.info("scanner with ID {} completed in {}", id, diffTimeString);
        isStop = true;

        ActiveScanEventPublisher.publishScanEvent(
                ScanEventPublisher.SCAN_COMPLETED_EVENT, this.getId());
        Stats.incCounter(ASCAN_SCAN_TIME_STATS, diffTimeMillis);

        for (int i = 0; i < listenerList.size(); i++) {
            // ZAP: Removed unnecessary cast.
            ScannerListener listener = listenerList.get(i);
            listener.scannerComplete(this.id);
        }

        // ZAP: Invokes scannerhooks with the scannercomplete method.
        for (int i = 0; i < hookList.size(); i++) {
            try {
                ScannerHook hook = hookList.get(i);
                hook.scannerComplete();
            } catch (Exception e) {
                LOGGER.info(
                        "An exception occurred while notifying a ScannerHook about scanner completion: {}",
                        e.getMessage(),
                        e);
            }
        }
    }

    void notifyFilteredMessage(HttpMessage msg, String reason) {
        for (int i = 0; i < listenerList.size(); i++) {
            ScannerListener listener = listenerList.get(i);
            listener.filteredMessage(msg, reason);
        }
    }

    void notifyAlertFound(Alert alert) {
        for (int i = 0; i < listenerList.size(); i++) {
            // ZAP: Removed unnecessary cast.
            ScannerListener listener = listenerList.get(i);
            listener.alertFound(alert);
        }
    }

    void notifyHostNewScan(String hostAndPort, HostProcess hostThread) {
        for (int i = 0; i < listenerList.size(); i++) {
            // ZAP: Removed unnecessary cast.
            ScannerListener listener = listenerList.get(i);
            listener.hostNewScan(this.id, hostAndPort, hostThread);
        }
    }

    // ZAP: support pause and notify parent
    public void pause() {
        this.pause = true;
        ActiveScanEventPublisher.publishScanEvent(
                ScanEventPublisher.SCAN_PAUSED_EVENT, this.getId());
    }

    public void resume() {
        this.pause = false;
        ActiveScanEventPublisher.publishScanEvent(
                ScanEventPublisher.SCAN_RESUMED_EVENT, this.getId());
    }

    public boolean isPaused() {
        return pause;
    }

    public void notifyNewMessage(HttpMessage msg) {
        for (int i = 0; i < listenerList.size(); i++) {
            ScannerListener listener = listenerList.get(i);
            listener.notifyNewMessage(msg);
        }
    }

    public void setExcludeList(List<String> urls) {
        if (urls != null) {
            excludeUrls = new ArrayList<>(urls.size());
            for (String url : urls) {
                Pattern p = Pattern.compile(url, Pattern.CASE_INSENSITIVE);
                excludeUrls.add(p);
            }
        } else {
            excludeUrls = new ArrayList<>(0);
        }
    }

    /**
     * Sets the URLs, as regular expressions, that the browsers the scan rules start must not
     * request, besides those the scan's context excludes. Unlike {@link #setExcludeList(List)},
     * this does not take the global exclusions, which keep URLs out of the history but are still
     * requested.
     *
     * @param urls the regular expressions, might be {@code null}.
     * @see #isInBrowserExcludeList(String)
     */
    public void setBrowserExcludeList(List<String> urls) {
        List<Pattern> patterns = new ArrayList<>();
        if (urls != null) {
            for (String url : urls) {
                patterns.add(Pattern.compile(url, Pattern.CASE_INSENSITIVE));
            }
        }
        browserExcludeUrls = patterns;
    }

    /**
     * Tells whether one of the {@link #setBrowserExcludeList(List) browser exclusions} matches the
     * given URL. The host processes check the scan's context too.
     *
     * @param url the URL.
     * @return {@code true} if an exclusion matches the URL, {@code false} otherwise.
     */
    public boolean isInBrowserExcludeList(String url) {
        for (Pattern p : browserExcludeUrls) {
            if (p.matcher(url).matches()) {
                return true;
            }
        }
        return false;
    }

    public boolean isInScope(String nodeName) {
        if (this.justScanInScope && !Model.getSingleton().getSession().isInScope(nodeName)) {
            // Restricted to urls in scope, and this isnt
            return false;
        }
        if (this.target.getContext() != null) {
            if (!target.getContext().isInContext(nodeName)) {
                // Restricted to nodes in the given context, and this isnt
                return false;
            }
        }

        if (excludeUrls != null) {
            for (Pattern p : excludeUrls) {
                if (p.matcher(nodeName).matches()) {
                    LOGGER.debug("URL excluded: {} Regex: {}", nodeName, p.pattern());
                    // Explicitly excluded
                    return false;
                }
            }
        }
        return true;
    }

    public void setStartNode(SiteNode startNode) {
        this.target = new Target(startNode);
    }

    public SiteNode getStartNode() {
        if (target != null) {
            return target.getStartNode();
        }
        return null;
    }

    public void setJustScanInScope(boolean scanInScope) {
        justScanInScope = scanInScope;
    }

    public boolean getJustScanInScope() {
        return justScanInScope;
    }

    public void setScanChildren(boolean scanChildren) {
        this.scanChildren = scanChildren;
    }

    public boolean scanChildren() {
        return this.scanChildren;
    }

    public List<HostProcess> getHostProcesses() {
        return this.hostProcesses;
    }

    public void setScannerParam(ScannerParam scannerParam) {
        this.scannerParam = scannerParam;
    }

    public void setScanPolicy(ScanPolicy scanPolicy) {
        this.scanPolicy = scanPolicy;
    }

    /**
     * Set the user to scan as. If null then the current session will be used.
     *
     * @param user
     */
    public void setUser(User user) {
        this.user = user;
    }

    /**
     * Gets the technologies used in the scan.
     *
     * @return the technologies, never {@code null} (since 2.6.0)
     * @since 2.4.0
     */
    public TechSet getTechSet() {
        return techSet;
    }

    /**
     * Sets the technologies to be used in the scan.
     *
     * @param techSet the technologies to be used during the scan
     * @since 2.4.0
     * @throws IllegalArgumentException (since 2.6.0) if the given parameter is {@code null}
     */
    public void setTechSet(TechSet techSet) {
        if (techSet == null) {
            throw new IllegalArgumentException("Parameter techSet must not be null.");
        }
        this.techSet = techSet;
    }

    public void addScriptCollection(ScriptCollection sc) {
        this.scriptCollections.add(sc);
    }

    public Set<ScriptCollection> getScriptCollections() {
        return this.scriptCollections;
    }

    public int getId() {
        return id;
    }

    public void setId(int id) {
        this.id = id;
    }

    List<ScanFilter> getScanFilters() {
        return scanFilters;
    }

    public void addScanFilter(ScanFilter scanFilter) {
        this.scanFilters.add(Objects.requireNonNull(scanFilter));
    }
}
