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
package org.parosproxy.paros.core.scanner;

import static java.util.Arrays.asList;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.everyItem;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.lessThan;
import static org.hamcrest.Matchers.nullValue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.function.BiConsumer;
import org.apache.commons.httpclient.URI;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.db.DatabaseException;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.OptionsParam;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.ascan.ScanPolicy;
import org.zaproxy.zap.extension.stats.InMemoryStats;
import org.zaproxy.zap.model.StructuralNode;
import org.zaproxy.zap.utils.I18N;
import org.zaproxy.zap.utils.Stats;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/**
 * Unit test for the order in which {@link HostProcess} scans the requests that destroy state: after
 * every rule has scanned the other requests.
 */
class HostProcessScanLastUnitTest {

    private static final String HOST = "http://localhost:80";

    private StructuralNode rootNode;
    private Scanner scanner;
    private ScannerParam scannerParam;
    private PluginFactory pluginFactory;
    private ScanPolicy scanPolicy;
    private InMemoryStats stats;

    /** What happened, in order: the scans ("rule:message") and the progress reported. */
    private List<String> events;

    @BeforeEach
    @SuppressWarnings("deprecation")
    void setup() {
        Constant.messages = new I18N(Locale.ENGLISH);
        rootNode = mock(StructuralNode.class);
        given(rootNode.getName()).willReturn("Sites");
        scanner = mock(Scanner.class);
        given(scanner.isInScope(any())).willReturn(true);
        given(scanner.scanChildren()).willReturn(true);
        scannerParam = mock(ScannerParam.class);
        Model model = mock(Model.class);
        Model.setSingletonForTesting(model);
        OptionsParam optionsParam = mock(OptionsParam.class);
        given(model.getOptionsParam()).willReturn(optionsParam);
        given(optionsParam.getConnectionParam())
                .willReturn(mock(org.parosproxy.paros.network.ConnectionParam.class));
        pluginFactory = mock(PluginFactory.class);
        given(pluginFactory.clone()).willReturn(pluginFactory);
        scanPolicy = mock(ScanPolicy.class);
        given(scanPolicy.getPluginFactory()).willReturn(pluginFactory);
        events = Collections.synchronizedList(new ArrayList<>());
        doAnswer(
                        invocation -> {
                            events.add("progress " + invocation.getArgument(2));
                            return null;
                        })
                .when(scanner)
                .notifyHostProgress(anyString(), any(), anyInt());
        stats = new InMemoryStats();
        Stats.addListener(stats);
    }

    @AfterEach
    void cleanUp() {
        Stats.removeListener(stats);
    }

    @Test
    void shouldScanTheGuestbooksClearButtonAfterEveryRuleScannedTheRest() throws Exception {
        // Given: DVWA's guestbook as the Traditional Spider records it, one form per button.
        RecordingHostProcess hostProcess = hostProcess();
        hostProcess.addStartNode(guestbook());
        setupPluginFactoryWith(appRule(11), appRule(12));
        // When
        hostProcess.run();
        // Then
        assertThat(
                scans(), contains("11:3", "11:1", "11:4", "12:3", "12:1", "12:4", "11:2", "12:2"));
        assertThat(hostProcess.getMessagesIdsToScanLast(), contains(2));
        assertThat(hostProcess.getTestTotalCount(), is(equalTo(4)));
        assertThat(stats.getStat(StateDestroyingRequests.STATS_SCANNED_LAST), is(equalTo(1L)));
        assertThat(stats.getStat(StateDestroyingRequests.STATS_NOT_SCANNED), is(nullValue()));
    }

    @Test
    void shouldScanInTheRecordedOrderWhenTurnedOff() throws Exception {
        // Given
        ZapXmlConfiguration config = new ZapXmlConfiguration();
        config.setProperty(StateDestroyingRequests.ENABLED_KEY, "false");
        given(scannerParam.getConfig()).willReturn(config);
        RecordingHostProcess hostProcess = hostProcess();
        hostProcess.addStartNode(guestbook());
        setupPluginFactoryWith(appRule(11), appRule(12));
        // When
        hostProcess.run();
        // Then
        assertThat(
                scans(), contains("11:2", "11:3", "11:1", "11:4", "12:2", "12:3", "12:1", "12:4"));
        assertThat(hostProcess.getMessagesIdsToScanLast(), is(empty()));
        assertThat(stats.getStat(StateDestroyingRequests.STATS_SCANNED_LAST), is(nullValue()));
    }

    @Test
    void shouldNotReportTheHostCompleteBeforeTheRequestsLeftUntilLastAreScanned() throws Exception {
        // Given: every rule has completed by the time the requests left until last are scanned.
        given(pluginFactory.totalPluginToRun()).willReturn(2);
        given(pluginFactory.totalPluginCompleted()).willReturn(2);
        RecordingHostProcess hostProcess = hostProcess();
        List<Integer> progressWhileScanningLast = new ArrayList<>();
        hostProcess.onScan =
                (rule, id) -> {
                    if (id == 2) {
                        progressWhileScanningLast.add(hostProcess.getPercentageComplete());
                    }
                };
        hostProcess.addStartNode(guestbook());
        setupPluginFactoryWith(appRule(11), appRule(12));
        // When
        hostProcess.run();
        // Then
        assertThat(progressWhileScanningLast, contains(99, 99));
        int lastScan = events.lastIndexOf("scan 12:2");
        assertThat(events.indexOf("progress 100"), is(equalTo(events.size() - 1)));
        assertThat(lastScan, is(lessThan(events.size() - 1)));
        assertThat(
                events.subList(0, lastScan),
                everyItem(is(org.hamcrest.Matchers.not("progress 100"))));
        assertThat(hostProcess.getPercentageComplete(), is(equalTo(100)));
    }

    @Test
    void shouldNotScanTheRequestsLeftUntilLastWithARuleSkippedBefore() throws Exception {
        // Given
        RecordingHostProcess hostProcess = hostProcess();
        AbstractAppPlugin skipped = appRule(12);
        hostProcess.onScan =
                (rule, id) -> {
                    if (rule.getId() == 12) {
                        hostProcess.pluginSkipped(skipped, "skipped by the user");
                    }
                };
        hostProcess.addStartNode(guestbook());
        setupPluginFactoryWith(appRule(11), skipped);
        // When
        hostProcess.run();
        // Then
        assertThat(scans(), contains("11:3", "11:1", "11:4", "12:3", "11:2"));
    }

    /**
     * As the real factory does: a rule counts as completed once it has scanned the last of the
     * other requests (the guestbook page, 4), before it scans the requests left until last.
     */
    private List<Plugin> completeRulesAfterTheirFirstPass(RecordingHostProcess hostProcess) {
        List<Plugin> completed = new java.util.concurrent.CopyOnWriteArrayList<>();
        given(pluginFactory.getCompleted()).willReturn(completed);
        hostProcess.onScan =
                (rule, id) -> {
                    if (id == 4) {
                        completed.add(rule);
                    }
                };
        return completed;
    }

    @Test
    void shouldSkipARuleThatStillHasTheRequestsLeftUntilLastToScan() throws Exception {
        // Given: rule 12 has completed its first pass when it is skipped, by the user or by its
        // alert limit, while rule 11 scans the request left until last.
        RecordingHostProcess hostProcess = hostProcess();
        AbstractAppPlugin second = appRule(12);
        completeRulesAfterTheirFirstPass(hostProcess);
        BiConsumer<Plugin, Integer> complete = hostProcess.onScan;
        hostProcess.onScan =
                (rule, id) -> {
                    complete.accept(rule, id);
                    if (rule.getId() == 11 && id == 2) {
                        hostProcess.pluginSkipped(second, "skipped by the user");
                    }
                };
        hostProcess.addStartNode(guestbook());
        setupPluginFactoryWith(appRule(11), second);
        // When
        hostProcess.run();
        // Then: rule 12 does not scan the request left until last.
        assertThat(scans(), contains("11:3", "11:1", "11:4", "12:3", "12:1", "12:4", "11:2"));
        assertThat(hostProcess.isSkipped(second), is(true));
        assertThat(hostProcess.getSkippedReason(second), is(equalTo("skipped by the user")));
    }

    @Test
    void shouldStopARuleSkippedWhileItScansTheRequestsLeftUntilLast() throws Exception {
        // Given: two requests left until last, and rule 11 skipped while it scans the first.
        RecordingHostProcess hostProcess = hostProcess();
        AbstractAppPlugin first = appRule(11);
        completeRulesAfterTheirFirstPass(hostProcess);
        BiConsumer<Plugin, Integer> complete = hostProcess.onScan;
        hostProcess.onScan =
                (rule, id) -> {
                    complete.accept(rule, id);
                    if (rule.getId() == 11 && id == 2) {
                        hostProcess.pluginSkipped(first, "too many alerts");
                    }
                };
        hostProcess.addStartNode(guestbookWithDelete());
        setupPluginFactoryWith(first, appRule(12));
        // When
        hostProcess.run();
        // Then: rule 11 stops there; rule 12 scans both.
        assertThat(
                scans(),
                contains("11:3", "11:1", "11:4", "12:3", "12:1", "12:4", "11:2", "12:2", "12:5"));
    }

    @Test
    void shouldNotSkipACompletedRuleWithNothingLeftToScan() throws Exception {
        // Given: no request destroys state, so a completed rule has nothing left to skip.
        RecordingHostProcess hostProcess = hostProcess();
        AbstractAppPlugin first = appRule(11);
        completeRulesAfterTheirFirstPass(hostProcess);
        BiConsumer<Plugin, Integer> complete = hostProcess.onScan;
        hostProcess.onScan =
                (rule, id) -> {
                    complete.accept(rule, id);
                    if (rule.getId() == 12 && id == 4) {
                        hostProcess.pluginSkipped(first, "skipped by the user");
                    }
                };
        StructuralNode parent = guestbook();
        given(parent.getChildIterator()).willReturn(asList(signNode, pageNode).iterator());
        hostProcess.addStartNode(parent);
        setupPluginFactoryWith(first, appRule(12));
        // When
        hostProcess.run();
        // Then
        assertThat(hostProcess.getMessagesIdsToScanLast(), is(empty()));
        assertThat(hostProcess.isSkipped(first), is(false));
    }

    @Test
    void shouldCountTheTimeOnTheRequestsLeftUntilLastTowardsTheRulesTimeLimit() throws Exception {
        // Given: a one-minute limit; rule 11's first pass took just under it.
        given(scannerParam.getMaxRuleDurationInMins()).willReturn(1);
        RecordingHostProcess hostProcess = hostProcess();
        AbstractAppPlugin first = appRule(11);
        long now = System.currentTimeMillis();
        given(first.getTimeStarted()).willReturn(new java.util.Date(now - 59_900));
        given(first.getTimeFinished()).willReturn(new java.util.Date(now));
        completeRulesAfterTheirFirstPass(hostProcess);
        BiConsumer<Plugin, Integer> complete = hostProcess.onScan;
        hostProcess.onScan =
                (rule, id) -> {
                    complete.accept(rule, id);
                    if (rule.getId() == 11 && id == 2) {
                        try {
                            Thread.sleep(400);
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                    }
                };
        hostProcess.addStartNode(guestbookWithDelete());
        setupPluginFactoryWith(first, appRule(12));
        // When
        hostProcess.run();
        // Then: the limit ends rule 11 after the first request left until last.
        assertThat(
                scans(),
                contains("11:3", "11:1", "11:4", "12:3", "12:1", "12:4", "11:2", "12:2", "12:5"));
        assertThat(hostProcess.isSkipped(first), is(true));
    }

    @Test
    void shouldStopScanningTheRequestsLeftUntilLastWhenTheScanStops() throws Exception {
        // Given
        RecordingHostProcess hostProcess = hostProcess();
        hostProcess.onScan =
                (rule, id) -> {
                    if (id == 2) {
                        hostProcess.stop();
                    }
                };
        hostProcess.addStartNode(guestbook());
        setupPluginFactoryWith(appRule(11), appRule(12));
        // When
        hostProcess.run();
        // Then
        assertThat(scans(), contains("11:3", "11:1", "11:4", "12:3", "12:1", "12:4", "11:2"));
        assertThat(stats.getStat(StateDestroyingRequests.STATS_SCANNED_LAST), is(equalTo(1L)));
        assertThat(stats.getStat(StateDestroyingRequests.STATS_NOT_SCANNED), is(equalTo(1L)));
        assertThat(hostProcess.getPercentageComplete(), is(equalTo(100)));
    }

    @Test
    void shouldScanNoMoreRequestsLeftUntilLastOnceTheScanStops() throws Exception {
        // Given: two requests left until last, the guestbook's Clear button and a sign-out link.
        RecordingHostProcess hostProcess = hostProcess();
        StructuralNode parent = guestbook();
        StructuralNode logout =
                withHistoryId(
                        createLeafNode(
                                parent, "GET:logout.php", "GET", "http://localhost/logout.php"),
                        5);
        given(parent.getChildIterator())
                .willReturn(asList(clearNode, signNode, pageNode, logout).iterator());
        hostProcess.onScan =
                (rule, id) -> {
                    if (id == 2) {
                        hostProcess.stop();
                    }
                };
        hostProcess.addStartNode(parent);
        setupPluginFactoryWith(appRule(11), appRule(12));
        // When
        hostProcess.run();
        // Then
        assertThat(hostProcess.getMessagesIdsToScanLast(), contains(2, 5));
        assertThat(scans(), contains("11:3", "11:1", "11:4", "12:3", "12:1", "12:4", "11:2"));
    }

    @Test
    void shouldReportTheHostCompleteWhenTheScanFailsBeforeTheRequestsLeftUntilLast()
            throws Exception {
        // Given
        given(pluginFactory.totalPluginToRun()).willReturn(2);
        given(pluginFactory.totalPluginCompleted()).willReturn(2);
        RecordingHostProcess hostProcess = hostProcess();
        hostProcess.addStartNode(guestbook());
        AbstractAppPlugin rule = appRule(11);
        given(pluginFactory.getPending()).willReturn(asList(rule));
        given(pluginFactory.existPluginToRun()).willReturn(true, true, false);
        given(pluginFactory.nextPlugin())
                .willReturn(rule)
                .willThrow(new IllegalStateException("broken rule"));
        // When
        hostProcess.run();
        // Then
        assertThat(scans(), contains("11:3", "11:1", "11:4"));
        assertThat(hostProcess.getPercentageComplete(), is(equalTo(100)));
        assertThat(events.get(events.size() - 1), is(equalTo("progress 100")));
    }

    @Test
    void shouldScanWithHostRulesOnceAndNotAgainLast() throws Exception {
        // Given
        RecordingHostProcess hostProcess = hostProcess();
        AbstractHostPlugin hostRule = createPlugin(AbstractHostPlugin.class, 10);
        given(hostRule.targets(any())).willReturn(true);
        hostProcess.addStartNode(guestbook());
        setupPluginFactoryWith(hostRule, appRule(11));
        // When
        hostProcess.run();
        // Then
        assertThat(scans(), contains("10:1", "11:3", "11:1", "11:4", "11:2"));
    }

    @Test
    void shouldScanASignOutLinkLast() throws Exception {
        // Given
        RecordingHostProcess hostProcess = hostProcess();
        StructuralNode parent =
                withHistoryId(
                        createNode(rootNode, "http://localhost", "GET", "http://localhost"), 1);
        given(rootNode.getChildIterator()).willReturn(asList(parent).iterator());
        StructuralNode logout =
                withHistoryId(
                        createLeafNode(
                                parent, "GET:logout.php", "GET", "http://localhost/logout.php"),
                        2);
        StructuralNode page =
                withHistoryId(
                        createLeafNode(parent, "GET:page", "GET", "http://localhost/page"), 3);
        given(parent.getChildIterator()).willReturn(asList(logout, page).iterator());
        hostProcess.addStartNode(parent);
        setupPluginFactoryWith(appRule(11));
        // When
        hostProcess.run();
        // Then
        assertThat(scans(), contains("11:1", "11:3", "11:2"));
    }

    @Test
    void shouldScanARequestThatCannotBeReadInTheRecordedOrder() throws Exception {
        // Given
        RecordingHostProcess hostProcess = hostProcess();
        StructuralNode parent = guestbook();
        given(clearNode.getHistoryReference().getHttpMessage())
                .willThrow(new DatabaseException("gone"));
        hostProcess.addStartNode(parent);
        setupPluginFactoryWith(appRule(11));
        // When
        hostProcess.run();
        // Then
        assertThat(scans(), contains("11:2", "11:3", "11:1", "11:4"));
        assertThat(hostProcess.getMessagesIdsToScanLast(), is(empty()));
    }

    private StructuralNode clearNode;
    private StructuralNode signNode;
    private StructuralNode pageNode;

    /**
     * The guestbook: the page (1), its form sent with the Clear button (2) and with the Sign button
     * (3), and the guestbook page (4).
     */
    private StructuralNode guestbook() throws Exception {
        StructuralNode parent =
                withHistoryId(
                        createNode(rootNode, "http://localhost", "GET", "http://localhost"), 1);
        given(rootNode.getChildIterator()).willReturn(asList(parent).iterator());
        clearNode =
                withHistoryId(
                        withForm(
                                createLeafNode(
                                        parent,
                                        "POST:guestbook(btnClear,txtName)",
                                        "POST",
                                        "http://localhost/guestbook"),
                                "txtName=ZAP&mtxMessage=&btnClear=Clear+Guestbook"),
                        2);
        signNode =
                withHistoryId(
                        withForm(
                                createLeafNode(
                                        parent,
                                        "POST:guestbook(btnSign,txtName)",
                                        "POST",
                                        "http://localhost/guestbook"),
                                "txtName=ZAP&mtxMessage=&btnSign=Sign+Guestbook"),
                        3);
        pageNode =
                withHistoryId(
                        createLeafNode(
                                parent, "GET:guestbook", "GET", "http://localhost/guestbook"),
                        4);
        given(parent.getChildIterator())
                .willReturn(asList(clearNode, signNode, pageNode).iterator());
        return parent;
    }

    /** The guestbook with a second request that destroys state: an entry's Delete button (5). */
    private StructuralNode guestbookWithDelete() throws Exception {
        StructuralNode parent = guestbook();
        StructuralNode deleteNode =
                withHistoryId(
                        withForm(
                                createLeafNode(
                                        parent,
                                        "POST:entry(btnDelete,id)",
                                        "POST",
                                        "http://localhost/guestbook/entry"),
                                "id=7&btnDelete=Delete+Entry"),
                        5);
        given(parent.getChildIterator())
                .willReturn(asList(clearNode, signNode, pageNode, deleteNode).iterator());
        return parent;
    }

    private List<String> scans() {
        List<String> scans = new ArrayList<>();
        synchronized (events) {
            for (String event : events) {
                if (event.startsWith("scan ")) {
                    scans.add(event.substring(5));
                }
            }
        }
        return scans;
    }

    private RecordingHostProcess hostProcess() {
        return new RecordingHostProcess(scanner, scannerParam, scanPolicy, events);
    }

    /** Records the messages each rule scans, instead of scanning them. */
    private static class RecordingHostProcess extends HostProcess {

        private final List<String> events;
        BiConsumer<Plugin, Integer> onScan = (rule, id) -> {};

        RecordingHostProcess(
                Scanner scanner, ScannerParam param, ScanPolicy policy, List<String> events) {
            super(HOST, scanner, param, policy, null);
            this.events = events;
        }

        @Override
        boolean scanMessage(Plugin plugin, int messageId) {
            events.add("scan " + plugin.getId() + ":" + messageId);
            onScan.accept(plugin, messageId);
            return true;
        }
    }

    private void setupPluginFactoryWith(Plugin first, Plugin second) {
        given(pluginFactory.getPending()).willReturn(asList(first, second));
        given(pluginFactory.existPluginToRun()).willReturn(true, true, false);
        given(pluginFactory.nextPlugin()).willReturn(first, second);
    }

    private void setupPluginFactoryWith(Plugin plugin) {
        given(pluginFactory.getPending()).willReturn(asList(plugin));
        given(pluginFactory.existPluginToRun()).willReturn(true, false);
        given(pluginFactory.nextPlugin()).willReturn(plugin);
    }

    private static AbstractAppPlugin appRule(int id) {
        AbstractAppPlugin plugin = createPlugin(AbstractAppPlugin.class, id);
        given(plugin.targets(any())).willReturn(true);
        return plugin;
    }

    private static <T extends Plugin> T createPlugin(Class<T> clazz, int id) {
        T plugin = mock(clazz);
        given(plugin.getId()).willReturn(id);
        given(plugin.getCodeName()).willReturn("MockedPlugin" + id);
        return plugin;
    }

    private static StructuralNode withHistoryId(StructuralNode node, int id) {
        given(node.getHistoryReference().getHistoryId()).willReturn(id);
        return node;
    }

    private static StructuralNode withForm(StructuralNode node, String body) throws Exception {
        HttpMessage msg = new HttpMessage(new URI(node.getURI().toString(), true));
        msg.getRequestHeader().setMethod("POST");
        msg.getRequestHeader()
                .setHeader(HttpHeader.CONTENT_TYPE, "application/x-www-form-urlencoded");
        msg.setRequestBody(body);
        given(node.getHistoryReference().getHttpMessage()).willReturn(msg);
        return node;
    }

    private static StructuralNode createLeafNode(
            StructuralNode parent, String name, String method, String uri) {
        StructuralNode node = createNode(parent, name, method, uri);
        given(node.isLeaf()).willReturn(true);
        given(node.getChildIterator()).willReturn(Collections.emptyIterator());
        return node;
    }

    private static StructuralNode createNode(
            StructuralNode parent, String name, String method, String uri) {
        StructuralNode node = mock(StructuralNode.class);
        given(node.getName()).willReturn(name);
        given(node.getMethod()).willReturn(method);
        HistoryReference historyReference = mock(HistoryReference.class);
        given(historyReference.getHistoryType()).willReturn(HistoryReference.TYPE_ZAP_USER);
        given(node.getHistoryReference()).willReturn(historyReference);
        try {
            given(node.getURI()).willReturn(new URI(uri, true));
            given(node.getParent()).willReturn(parent);
            given(historyReference.getHttpMessage()).willReturn(mock(HttpMessage.class));
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
        given(node.isSameAs(node)).willReturn(true);
        return node;
    }
}
