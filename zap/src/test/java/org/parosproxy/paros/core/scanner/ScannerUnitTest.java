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

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.is;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.WithConfigsTest;
import org.zaproxy.zap.extension.ascan.ScanPolicy;
import org.zaproxy.zap.model.StructuralNode;
import org.zaproxy.zap.model.Target;

/** Unit test for {@link Scanner}. */
class ScannerUnitTest extends WithConfigsTest {

    @Test
    void shouldHaveNoBrowserExclusionsByDefault() {
        Scanner scanner = new Scanner(mock(ScannerParam.class), mock(ScanPolicy.class), null);
        assertThat(
                scanner.isInBrowserExcludeList("https://clinic.test/portal/sign-out"), is(false));
    }

    @Test
    void shouldMatchBrowserExclusionsIgnoringCase() {
        // Given
        Scanner scanner = new Scanner(mock(ScannerParam.class), mock(ScanPolicy.class), null);
        // When
        scanner.setBrowserExcludeList(List.of("https://clinic\\.test/portal/sign-out.*"));
        // Then
        assertThat(scanner.isInBrowserExcludeList("HTTPS://CLINIC.TEST/portal/SIGN-OUT"), is(true));
        assertThat(scanner.isInBrowserExcludeList("https://clinic.test/portal/sign-in"), is(false));
        assertThat(
                scanner.isInBrowserExcludeList("x https://clinic.test/portal/sign-out"), is(false));
    }

    @Test
    void shouldClearBrowserExclusions() {
        // Given
        Scanner scanner = new Scanner(mock(ScannerParam.class), mock(ScanPolicy.class), null);
        scanner.setBrowserExcludeList(List.of(".*"));
        // When
        scanner.setBrowserExcludeList(null);
        // Then
        assertThat(scanner.isInBrowserExcludeList("https://clinic.test/"), is(false));
    }

    @Test
    void shouldKeepBrowserExclusionsApartFromTheScanExclusions() {
        // Given: the scan's list includes the global exclusions, which browsers still request.
        Scanner scanner = new Scanner(mock(ScannerParam.class), mock(ScanPolicy.class), null);
        // When
        scanner.setExcludeList(List.of(".*"));
        // Then
        assertThat(scanner.isInBrowserExcludeList("https://clinic.test/"), is(false));
    }

    @Test
    void shouldScanEveryHostOfStartNodesEvenWithFewerHostThreads() throws Exception {
        // Given
        ScannerParam scannerParam = mock(ScannerParam.class);
        given(scannerParam.getHostPerScan()).willReturn(1);
        CountDownLatch started = new CountDownLatch(2);
        CountDownLatch release = new CountDownLatch(1);
        Map<String, HostProcess> hostProcesses = new ConcurrentHashMap<>();
        Scanner scanner =
                new Scanner(scannerParam, mock(ScanPolicy.class), null) {
                    @Override
                    HostProcess createHostProcess(String hostAndPort, StructuralNode node) {
                        HostProcess hostProcess = mock(HostProcess.class);
                        doAnswer(
                                        invocation -> {
                                            started.countDown();
                                            release.await(30, TimeUnit.SECONDS);
                                            return null;
                                        })
                                .when(hostProcess)
                                .run();
                        hostProcesses.put(hostAndPort, hostProcess);
                        return hostProcess;
                    }
                };
        Target target =
                new Target(
                        List.of(
                                createNode("http://a.example/page"),
                                createNode("http://b.example/page")));
        Thread scan = new Thread(() -> scanner.scan(target));
        // When
        scan.start();
        // The first host holds the only host thread until released.
        Thread.sleep(500);
        release.countDown();
        // Then
        assertThat(started.await(10, TimeUnit.SECONDS), is(true));
        scan.join(10_000);
        assertThat(scan.isAlive(), is(false));
        assertThat(hostProcesses.keySet().size(), is(2));
    }

    @Test
    void shouldScanAHostTheSitesTreeHoldsTwiceWithOneHostProcess() throws Exception {
        // Given: a context whose top nodes hold the same host twice (concurrent Sites tree
        // inserts); each node became a host process and the whole active scan ran twice.
        Map<String, HostProcess> created = new ConcurrentHashMap<>();
        java.util.List<StructuralNode> added = new java.util.concurrent.CopyOnWriteArrayList<>();
        Scanner scanner = recordingScanner(created, added);
        org.zaproxy.zap.model.Context context = mock(org.zaproxy.zap.model.Context.class);
        org.parosproxy.paros.model.SiteNode root =
                new org.parosproxy.paros.model.SiteNode(null, -1, "Root");
        org.parosproxy.paros.model.SiteNode first =
                new org.parosproxy.paros.model.SiteNode(null, -1, "https://clinic.test");
        org.parosproxy.paros.model.SiteNode second =
                new org.parosproxy.paros.model.SiteNode(null, -1, "https://clinic.test");
        org.parosproxy.paros.model.SiteNode other =
                new org.parosproxy.paros.model.SiteNode(null, -1, "https://other.test");
        root.add(first);
        root.add(second);
        root.add(other);
        given(context.getTopNodesInContextFromSiteTree())
                .willReturn(java.util.List.of(first, second, other));
        // When
        scanner.scan(new Target(context));
        // Then
        assertThat(
                created.keySet(), containsInAnyOrder("https://clinic.test", "https://other.test"));
        assertThat(added.size(), is(1));
    }

    @Test
    void shouldScanAHostTheRootHoldsTwiceWithOneHostProcess() throws Exception {
        // Given
        Map<String, HostProcess> created = new ConcurrentHashMap<>();
        java.util.List<StructuralNode> added = new java.util.concurrent.CopyOnWriteArrayList<>();
        Scanner scanner = recordingScanner(created, added);
        java.util.List<StructuralNode> children =
                java.util.List.of(
                        createNode("https://clinic.test/"),
                        createNode("https://clinic.test/portal"),
                        createNode("https://other.test/"));
        StructuralNode root = mock(StructuralNode.class);
        given(root.isRoot()).willReturn(true);
        given(root.getChildIterator()).willReturn(children.iterator());
        // When
        scanner.scan(new Target(java.util.List.of(root)));
        // Then
        assertThat(
                created.keySet(), containsInAnyOrder("https://clinic.test", "https://other.test"));
        assertThat(added.size(), is(1));
    }

    /** A scanner with one host thread whose host processes run until they are stopped. */
    private static Scanner blockingScanner(Map<String, HostProcess> created, List<String> started) {
        ScannerParam scannerParam = mock(ScannerParam.class);
        given(scannerParam.getHostPerScan()).willReturn(1);
        return new Scanner(scannerParam, mock(ScanPolicy.class), null) {
            @Override
            HostProcess createHostProcess(String hostAndPort, StructuralNode node) {
                HostProcess hostProcess = mock(HostProcess.class);
                CountDownLatch stopped = new CountDownLatch(1);
                doAnswer(
                                invocation -> {
                                    stopped.countDown();
                                    return null;
                                })
                        .when(hostProcess)
                        .stop();
                org.mockito.Mockito.lenient()
                        .doAnswer(
                                invocation -> {
                                    started.add(hostAndPort);
                                    stopped.await(30, TimeUnit.SECONDS);
                                    return null;
                                })
                        .when(hostProcess)
                        .run();
                created.put(hostAndPort, hostProcess);
                return hostProcess;
            }
        };
    }

    private static void waitFor(java.util.function.BooleanSupplier condition) throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (!condition.getAsBoolean()) {
            assertThat("condition met in time", System.nanoTime() < deadline, is(true));
            Thread.sleep(10);
        }
    }

    @Test
    void shouldNotStartAHostOnceTheScanHasStopped() throws Exception {
        // Given: one host thread and three hosts. The first runs; the second waits for the thread.
        Map<String, HostProcess> created = new ConcurrentHashMap<>();
        List<String> started = new java.util.concurrent.CopyOnWriteArrayList<>();
        Scanner scanner = blockingScanner(created, started);
        // Told of each host given a thread, by the thread that starts it (not the host's own).
        List<String> announced = new java.util.concurrent.CopyOnWriteArrayList<>();
        scanner.addScannerListener(
                new ScannerListener() {
                    @Override
                    public void scannerComplete(int id) {}

                    @Override
                    public void hostNewScan(int id, String hostAndPort, HostProcess hostThread) {
                        announced.add(hostAndPort);
                    }

                    @Override
                    public void hostProgress(
                            int id, String hostAndPort, String msg, int percentage) {}

                    @Override
                    public void hostComplete(int id, String hostAndPort) {}

                    @Override
                    public void alertFound(Alert alert) {}

                    @Override
                    public void notifyNewMessage(HttpMessage msg) {}
                });
        Target target =
                new Target(
                        List.of(
                                createNode("http://a.example/page"),
                                createNode("http://b.example/page"),
                                createNode("http://c.example/page")));
        Thread scan = new Thread(() -> scanner.scan(target));
        scan.start();
        waitFor(() -> scanner.getHostProcesses().size() == 2 && started.size() == 1);
        // When: the scan stops. The first host ends, so the host thread is free again.
        scanner.stop();
        scan.join(10_000);
        // Then: no other host was started, and every host process was told to stop.
        assertThat(scan.isAlive(), is(false));
        assertThat(created.size(), is(3));
        assertThat(announced, is(List.of("http://a.example")));
        Thread.sleep(200);
        assertThat(started.size(), is(1));
        for (HostProcess hostProcess : created.values()) {
            org.mockito.Mockito.verify(hostProcess, org.mockito.Mockito.atLeastOnce()).stop();
        }
        assertThat(scanner.getHostProcesses().size(), is(3));
    }

    @Test
    void shouldLetOthersReadTheHostProcessesWhileHostsAreAdded() throws Exception {
        // Given: a reader (the API, the progress dialog, a host reporting progress) part way
        // through the host processes when the scanner thread adds the next host.
        Map<String, HostProcess> created = new ConcurrentHashMap<>();
        List<String> started = new java.util.concurrent.CopyOnWriteArrayList<>();
        Scanner scanner = blockingScanner(created, started);
        Target target =
                new Target(
                        List.of(
                                createNode("http://a.example/page"),
                                createNode("http://b.example/page"),
                                createNode("http://c.example/page")));
        Thread scan = new Thread(() -> scanner.scan(target));
        scan.start();
        waitFor(() -> scanner.getHostProcesses().size() == 2 && started.size() == 1);
        java.util.Iterator<HostProcess> reader = scanner.getHostProcesses().iterator();
        reader.next();
        // When: the first host ends, the second takes the thread and the third is added.
        created.get(started.get(0)).stop();
        waitFor(() -> scanner.getHostProcesses().size() == 3);
        // Then: the reader finishes what it was reading.
        int read = 1;
        while (reader.hasNext()) {
            reader.next();
            read++;
        }
        assertThat(read, is(2));
        scanner.stop();
        scan.join(10_000);
        assertThat(scan.isAlive(), is(false));
    }

    private static Scanner recordingScanner(
            Map<String, HostProcess> created, java.util.List<StructuralNode> added) {
        ScannerParam scannerParam = mock(ScannerParam.class);
        given(scannerParam.getHostPerScan()).willReturn(2);
        return new Scanner(scannerParam, mock(ScanPolicy.class), null) {
            @Override
            HostProcess createHostProcess(String hostAndPort, StructuralNode node) {
                assertThat(created.containsKey(hostAndPort), is(false));
                HostProcess hostProcess = mock(HostProcess.class);
                org.mockito.Mockito.lenient()
                        .doAnswer(
                                invocation -> {
                                    added.add(invocation.getArgument(0));
                                    return null;
                                })
                        .when(hostProcess)
                        .addStartNode(org.mockito.ArgumentMatchers.any());
                created.put(hostAndPort, hostProcess);
                return hostProcess;
            }
        };
    }

    private static StructuralNode createNode(String url) {
        StructuralNode node = mock(StructuralNode.class);
        given(node.getName()).willReturn(url);
        given(node.isRoot()).willReturn(false);
        return node;
    }
}
