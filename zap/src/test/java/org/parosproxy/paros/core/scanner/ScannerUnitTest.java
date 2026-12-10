/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The ZAP Development Team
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

    private static StructuralNode createNode(String url) {
        StructuralNode node = mock(StructuralNode.class);
        given(node.getName()).willReturn(url);
        given(node.isRoot()).willReturn(false);
        return node;
    }
}
