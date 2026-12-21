/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The ZAP Development Team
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
package org.parosproxy.paros.common;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.lessThan;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;

import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

class ThreadPoolUnitTest {

    @Test
    void shouldInterruptRunningThreads() throws Exception {
        // Given
        ThreadPool pool = new ThreadPool(1);
        CountDownLatch started = new CountDownLatch(1);
        AtomicBoolean wasInterrupted = new AtomicBoolean();
        Thread t =
                pool.getFreeThreadAndRun(
                        () -> {
                            started.countDown();
                            try {
                                Thread.sleep(Long.MAX_VALUE);
                            } catch (InterruptedException e) {
                                wasInterrupted.set(true);
                            }
                        });
        started.await();
        // When
        pool.interrupt();
        t.join(2000);
        // Then
        assertThat(wasInterrupted.get(), is(true));
    }

    @Test
    void shouldNotReturnThreadAfterInterrupt() {
        // Given
        ThreadPool pool = new ThreadPool(2);
        pool.interrupt();
        // When
        Thread t = pool.getFreeThreadAndRun(() -> {});
        // Then
        assertThat(t, is(nullValue()));
    }

    @Test
    void shouldRestoreInterruptedStateAfterWaitAllThreadComplete() throws Exception {
        // Given
        ThreadPool pool = new ThreadPool(1);
        CountDownLatch started = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        pool.getFreeThreadAndRun(
                () -> {
                    started.countDown();
                    try {
                        release.await();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                });
        started.await();
        Thread.currentThread().interrupt();
        // When
        try {
            pool.waitAllThreadComplete(5000);
            // Then
            assertThat(Thread.currentThread().isInterrupted(), is(true));
        } finally {
            Thread.interrupted();
            release.countDown();
        }
    }

    @Test
    void shouldNotWaitForFreeThreadWithoutTimeout() throws Exception {
        // Given
        ThreadPool pool = new ThreadPool(1);
        CountDownLatch release = new CountDownLatch(1);
        pool.getFreeThreadAndRun(() -> awaitQuietly(release));
        try {
            // When
            Thread t = pool.getFreeThreadAndRun(() -> {});
            // Then
            assertThat(t, is(nullValue()));
        } finally {
            release.countDown();
        }
    }

    @Test
    void shouldStartWaitingTaskAsSoonAsThreadIsFree() throws Exception {
        // Given
        ThreadPool pool = new ThreadPool(1);
        CountDownLatch release = new CountDownLatch(1);
        pool.getFreeThreadAndRun(() -> awaitQuietly(release));
        CountDownLatch ran = new CountDownLatch(1);
        AtomicLong releasedAt = new AtomicLong();
        CompletableFuture<Thread> waiting =
                CompletableFuture.supplyAsync(
                        () -> pool.getFreeThreadAndRun(ran::countDown, 60_000));
        Thread.sleep(300);
        // When
        releasedAt.set(System.nanoTime());
        release.countDown();
        Thread t = waiting.get(30, TimeUnit.SECONDS);
        long waitedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - releasedAt.get());
        // Then
        assertThat(t, is(notNullValue()));
        assertThat(ran.await(10, TimeUnit.SECONDS), is(true));
        assertThat(waitedMillis, is(lessThan(5_000L)));
    }

    @Test
    void shouldNotStartAWaitingTaskCancelledBeforeAThreadIsFree() throws Exception {
        // Given: the one thread is busy; a task waits for it, to be started unless cancelled.
        ThreadPool pool = new ThreadPool(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicBoolean cancelled = new AtomicBoolean();
        pool.getFreeThreadAndRun(
                () -> {
                    // The task that ends is the one the cancel stopped, as a host the scan stopped.
                    cancelled.set(true);
                    awaitQuietly(release);
                });
        AtomicBoolean ran = new AtomicBoolean();
        CompletableFuture<Thread> waiting =
                CompletableFuture.supplyAsync(
                        () ->
                                pool.getFreeThreadAndRun(
                                        () -> ran.set(true), 60_000, cancelled::get));
        Thread.sleep(300);
        // When
        release.countDown();
        Thread t = waiting.get(30, TimeUnit.SECONDS);
        // Then
        assertThat(t, is(nullValue()));
        Thread.sleep(200);
        assertThat(ran.get(), is(false));
        assertThat(pool.getFreeThreadAndRun(() -> {}), is(notNullValue()));
    }

    @Test
    void shouldReturnNullIfNoThreadIsFreeInTime() throws Exception {
        // Given
        ThreadPool pool = new ThreadPool(1);
        CountDownLatch release = new CountDownLatch(1);
        pool.getFreeThreadAndRun(() -> awaitQuietly(release));
        try {
            long start = System.nanoTime();
            // When
            Thread t = pool.getFreeThreadAndRun(() -> {}, 150);
            // Then
            long waitedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
            assertThat(t, is(nullValue()));
            assertThat(waitedMillis, is(greaterThanOrEqualTo(140L)));
        } finally {
            release.countDown();
        }
    }

    @Test
    void shouldStopWaitingWhenPoolIsInterrupted() throws Exception {
        // Given
        ThreadPool pool = new ThreadPool(1);
        CountDownLatch started = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        pool.getFreeThreadAndRun(
                () -> {
                    started.countDown();
                    // Ignores interrupts, so only the pool's interrupt can end the wait.
                    while (release.getCount() > 0) {
                        try {
                            release.await();
                        } catch (InterruptedException e) {
                            // Keeps running.
                        }
                    }
                });
        started.await();
        CompletableFuture<Thread> waiting =
                CompletableFuture.supplyAsync(() -> pool.getFreeThreadAndRun(() -> {}, 60_000));
        Thread.sleep(300);
        try {
            // When
            pool.interrupt();
            // Then
            assertThat(waiting.get(10, TimeUnit.SECONDS), is(nullValue()));
        } finally {
            release.countDown();
        }
    }

    @Test
    void shouldRestoreInterruptedStateWhenWaitIsInterrupted() throws Exception {
        // Given
        ThreadPool pool = new ThreadPool(1);
        CountDownLatch release = new CountDownLatch(1);
        pool.getFreeThreadAndRun(() -> awaitQuietly(release));
        Thread.currentThread().interrupt();
        try {
            // When
            Thread t = pool.getFreeThreadAndRun(() -> {}, 60_000);
            // Then
            assertThat(t, is(nullValue()));
            assertThat(Thread.currentThread().isInterrupted(), is(true));
        } finally {
            Thread.interrupted();
            release.countDown();
        }
    }

    @Test
    void shouldFreeThreadWhenTaskThrows() throws Exception {
        // Given
        ThreadPool pool = new ThreadPool(1);
        Thread failing =
                pool.getFreeThreadAndRun(
                        () -> {
                            throw new IllegalStateException("Task failure");
                        });
        failing.setUncaughtExceptionHandler((thread, e) -> {});
        CountDownLatch ran = new CountDownLatch(1);
        // When
        Thread t = pool.getFreeThreadAndRun(ran::countDown, 10_000);
        // Then
        assertThat(t, is(notNullValue()));
        assertThat(ran.await(10, TimeUnit.SECONDS), is(true));
    }

    private static void awaitQuietly(CountDownLatch latch) {
        try {
            latch.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
