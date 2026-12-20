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
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.parosproxy.paros.network.HttpMessage;

/** Unit test for {@link SharedStateRules}. */
@Timeout(60)
class SharedStateRulesUnitTest {

    private final ExecutorService pool = Executors.newFixedThreadPool(8);

    @AfterEach
    void shutdown() {
        pool.shutdownNow();
    }

    @ParameterizedTest
    @ValueSource(ints = {40016, 40017, 40014, 90035, 40031, 40043, 40046, 40047, 90023, 90036})
    void shouldGuardRulesWithUnsafeSharedState(int pluginId) {
        assertThat(SharedStateRules.lockFor(pluginId), is(notNullValue()));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 6, 40012, 40018, 90020, 300001})
    void shouldNotGuardOtherRules(int pluginId) {
        assertThat(SharedStateRules.lockFor(pluginId), is(nullValue()));
    }

    @Test
    void shouldNeverRunTwoWritersOfTheSameStateAtOnce() throws Exception {
        // Given: the persistent XSS prime and spider rules both write the source-sink state.
        int[] writers = {40016, 40017, 40016, 40017, 40016, 40017, 40016, 40017};
        // When / Then
        assertThat(mostAtOnce(writers, 20), is(equalTo(1)));
    }

    @Test
    void shouldNeverRunTwoOutOfBandRulesAtOnce() throws Exception {
        int[] writers = {40046, 90023, 40043, 40047, 90036, 40031, 40046, 90023};
        assertThat(mostAtOnce(writers, 20), is(equalTo(1)));
    }

    @Test
    void shouldLetReadersOfTheSameStateRunTogether() throws Exception {
        CountDownLatch together = new CountDownLatch(4);
        List<Future<Boolean>> runs = new ArrayList<>();
        for (int pluginId : new int[] {40014, 90035, 40014, 90035}) {
            runs.add(
                    pool.submit(
                            () ->
                                    SharedStateRules.run(
                                            pluginId,
                                            () -> false,
                                            () -> {
                                                together.countDown();
                                                await(together);
                                            })));
        }
        for (Future<Boolean> run : runs) {
            assertThat(run.get(30, TimeUnit.SECONDS), is(true));
        }
    }

    @Test
    void shouldNotRunAReaderWhileAWriterRuns() throws Exception {
        CountDownLatch writing = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicBoolean readDuringWrite = new AtomicBoolean();
        AtomicBoolean writerDone = new AtomicBoolean();
        Future<Boolean> writer =
                pool.submit(
                        () ->
                                SharedStateRules.run(
                                        40016,
                                        () -> false,
                                        () -> {
                                            writing.countDown();
                                            await(release);
                                            writerDone.set(true);
                                        }));
        writing.await();
        Future<Boolean> reader =
                pool.submit(
                        () ->
                                SharedStateRules.run(
                                        40014,
                                        () -> false,
                                        () -> readDuringWrite.set(!writerDone.get())));
        Thread.sleep(300);
        assertThat(reader.isDone(), is(false));
        release.countDown();
        assertThat(writer.get(30, TimeUnit.SECONDS), is(true));
        assertThat(reader.get(30, TimeUnit.SECONDS), is(true));
        assertThat(readDuringWrite.get(), is(false));
    }

    @Test
    void shouldRunUnguardedRulesConcurrentlyWithGuardedOnes() throws Exception {
        CountDownLatch writing = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        Future<Boolean> writer =
                pool.submit(
                        () ->
                                SharedStateRules.run(
                                        40046,
                                        () -> false,
                                        () -> {
                                            writing.countDown();
                                            await(release);
                                        }));
        writing.await();
        AtomicBoolean ran = new AtomicBoolean();
        assertThat(SharedStateRules.run(40018, () -> false, () -> ran.set(true)), is(true));
        assertThat(ran.get(), is(true));
        release.countDown();
        assertThat(writer.get(30, TimeUnit.SECONDS), is(true));
    }

    @Test
    void shouldGiveUpWaitingAndNotScanOnceStopped() throws Exception {
        CountDownLatch writing = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        Future<Boolean> holder =
                pool.submit(
                        () ->
                                SharedStateRules.run(
                                        90023,
                                        () -> false,
                                        () -> {
                                            writing.countDown();
                                            await(release);
                                        }));
        writing.await();
        AtomicBoolean stopped = new AtomicBoolean();
        AtomicBoolean scanned = new AtomicBoolean();
        Future<Boolean> waiter =
                pool.submit(
                        () -> SharedStateRules.run(40046, stopped::get, () -> scanned.set(true)));
        Thread.sleep(250);
        stopped.set(true);
        assertThat(waiter.get(30, TimeUnit.SECONDS), is(false));
        assertThat(scanned.get(), is(false));
        release.countDown();
        assertThat(holder.get(30, TimeUnit.SECONDS), is(true));
        // The lock is free again.
        assertThat(SharedStateRules.run(40046, () -> false, () -> scanned.set(true)), is(true));
        assertThat(scanned.get(), is(true));
    }

    @Test
    void shouldReleaseTheLockWhenTheScanThrows() throws Exception {
        Future<?> failing =
                pool.submit(
                        () ->
                                SharedStateRules.run(
                                        40017,
                                        () -> false,
                                        () -> {
                                            throw new IllegalStateException("rule failed");
                                        }));
        try {
            failing.get(30, TimeUnit.SECONDS);
        } catch (java.util.concurrent.ExecutionException expected) {
            // The rule's exception reaches the caller.
        }
        AtomicBoolean ran = new AtomicBoolean();
        assertThat(
                pool.submit(() -> SharedStateRules.run(40016, () -> false, () -> ran.set(true)))
                        .get(30, TimeUnit.SECONDS),
                is(true));
        assertThat(ran.get(), is(true));
    }

    @Test
    void shouldScanAGuardedRuleThroughAPluginRun() {
        // Given: the persistent XSS prime rule, as the scanner runs it.
        AbstractPlugin prime = spy(PluginTestUtils.createAbstractPlugin(40016));
        HostProcess parent = mock(HostProcess.class);
        prime.init(new HttpMessage(), parent);
        // When
        prime.run();
        // Then
        verify(prime).scan();
        assertThat(SharedStateRules.run(40017, () -> false, () -> {}), is(true));
    }

    @Test
    void shouldHoldAPluginRunWhileAnotherWriterOfItsStateScans() throws Exception {
        // Given: the persistent XSS spider rule is scanning.
        CountDownLatch writing = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        Future<Boolean> spider =
                pool.submit(
                        () ->
                                SharedStateRules.run(
                                        40017,
                                        () -> false,
                                        () -> {
                                            writing.countDown();
                                            await(release);
                                        }));
        writing.await();
        AtomicBoolean scanned = new AtomicBoolean();
        AbstractPlugin prime = spy(PluginTestUtils.createAbstractPlugin(40016));
        org.mockito.Mockito.doAnswer(
                        invocation -> {
                            scanned.set(true);
                            return null;
                        })
                .when(prime)
                .scan();
        prime.init(new HttpMessage(), mock(HostProcess.class));
        // When
        Future<?> run = pool.submit(prime::run);
        Thread.sleep(300);
        // Then
        assertThat(scanned.get(), is(false));
        release.countDown();
        run.get(30, TimeUnit.SECONDS);
        assertThat(spider.get(30, TimeUnit.SECONDS), is(true));
        assertThat(scanned.get(), is(true));
    }

    @Test
    void shouldNotScanAGuardedRuleOnceItsScanStopped() {
        AbstractPlugin ssrf = spy(PluginTestUtils.createAbstractPlugin(40046));
        HostProcess parent = mock(HostProcess.class);
        given(parent.isStop()).willReturn(true);
        ssrf.init(new HttpMessage(), parent);
        ssrf.run();
        verify(ssrf, never()).scan();
    }

    private int mostAtOnce(int[] pluginIds, int scansEach) throws Exception {
        AtomicInteger running = new AtomicInteger();
        AtomicInteger most = new AtomicInteger();
        List<Future<?>> runs = new ArrayList<>();
        for (int pluginId : pluginIds) {
            runs.add(
                    pool.submit(
                            () -> {
                                for (int i = 0; i < scansEach; i++) {
                                    SharedStateRules.run(
                                            pluginId,
                                            () -> false,
                                            () -> {
                                                most.accumulateAndGet(
                                                        running.incrementAndGet(), Math::max);
                                                Thread.yield();
                                                running.decrementAndGet();
                                            });
                                }
                            }));
        }
        for (Future<?> run : runs) {
            run.get(30, TimeUnit.SECONDS);
        }
        return most.get();
    }

    private static void await(CountDownLatch latch) {
        try {
            if (!latch.await(30, TimeUnit.SECONDS)) {
                throw new IllegalStateException("timed out");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }
}
