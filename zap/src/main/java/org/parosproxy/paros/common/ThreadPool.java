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
// ZAP: 2014/04/01 Changed to allow to set a name to created threads.
// ZAP: 2016/09/22 JavaDoc tweaks
// ZAP: 2019/06/01 Normalise line endings.
// ZAP: 2019/06/05 Normalise format/style.
// WireZap: 2026/12/09 Allow to wait for a free thread, woken as soon as a task ends.
package org.parosproxy.paros.common;

import java.util.Objects;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.stream.Stream;

public class ThreadPool {

    private Thread[] pool = null;
    // Whether the task started in each slot is still running. A slot is free again as soon as its
    // task ends, even if its thread has not yet finished exiting.
    private final boolean[] running;
    private final String threadsBaseName;
    private boolean interrupted;

    public ThreadPool(int maxThreadCount) {
        this(maxThreadCount, null);
    }

    public ThreadPool(int maxThreadCount, String threadsBaseName) {
        pool = new Thread[maxThreadCount];
        running = new boolean[maxThreadCount];
        this.threadsBaseName = threadsBaseName;
    }

    /**
     * Gets a free thread from the thread pool. If there is no free thread, returns {@code null}.
     *
     * @param runnable the {@code Runnable} to be run in the thread
     * @return the {@code Thread}, already started, with the given {@code Runnable}, or {@code null}
     *     if none available.
     */
    public synchronized Thread getFreeThreadAndRun(Runnable runnable) {
        if (interrupted) {
            return null;
        }

        for (int i = 0; i < pool.length; i++) {
            if (!running[i]) {
                int slot = i;
                running[slot] = true;
                pool[slot] =
                        new Thread(
                                () -> {
                                    try {
                                        runnable.run();
                                    } finally {
                                        taskDone(slot);
                                    }
                                });
                if (threadsBaseName != null) {
                    pool[slot].setName(threadsBaseName + slot);
                }
                pool[slot].setDaemon(true);
                try {
                    pool[slot].start();
                } catch (RuntimeException | Error e) {
                    // The task never ran, so its slot is free again.
                    running[slot] = false;
                    throw e;
                }
                return pool[slot];
            }
        }
        return null;
    }

    /**
     * Gets a free thread from the thread pool, waiting up to the given time for one to become free.
     *
     * <p>Unlike polling {@link #getFreeThreadAndRun(Runnable)}, the wait ends as soon as a running
     * task ends, so the next task starts without a delay.
     *
     * @param runnable the {@code Runnable} to be run in the thread
     * @param maxWaitMillis the maximum time to wait for a free thread, in milliseconds
     * @return the {@code Thread}, already started, with the given {@code Runnable}, or {@code null}
     *     if none became free in time, the pool was interrupted, or the calling thread was
     *     interrupted while waiting (its interrupted status is then set again).
     * @since 2.18.0
     */
    public synchronized Thread getFreeThreadAndRun(Runnable runnable, long maxWaitMillis) {
        return getFreeThreadAndRun(runnable, maxWaitMillis, () -> false);
    }

    /**
     * Gets a free thread from the thread pool, as {@link #getFreeThreadAndRun(Runnable, long)},
     * unless {@code cancelled} is {@code true} when a thread is free: then none is started.
     *
     * <p>The condition is read each time a thread may be free, under the pool's lock, so a task
     * whose wait ends because another task ended (stopped) is not started if the stop said so.
     *
     * @param runnable the {@code Runnable} to be run in the thread
     * @param maxWaitMillis the maximum time to wait for a free thread, in milliseconds
     * @param cancelled whether the task must no longer be started
     * @return the {@code Thread}, already started, with the given {@code Runnable}, or {@code null}
     *     if cancelled, none became free in time, the pool was interrupted, or the calling thread
     *     was interrupted while waiting (its interrupted status is then set again).
     * @since 2.18.0
     */
    public synchronized Thread getFreeThreadAndRun(
            Runnable runnable, long maxWaitMillis, BooleanSupplier cancelled) {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(maxWaitMillis);
        while (true) {
            if (cancelled.getAsBoolean()) {
                return null;
            }
            Thread thread = getFreeThreadAndRun(runnable);
            if (thread != null || interrupted) {
                return thread;
            }
            long remaining = deadline - System.nanoTime();
            if (remaining <= 0) {
                return null;
            }
            try {
                TimeUnit.NANOSECONDS.timedWait(this, remaining);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return null;
            }
        }
    }

    private synchronized void taskDone(int slot) {
        running[slot] = false;
        notifyAll();
    }

    /**
     * Waits until all threads finish its tasks (at most some time for each).
     *
     * <p>If not completed yet, do not wait. Each thread should kill itself.
     *
     * @param waitInMillis the number of milliseconds to wait for the threads
     */
    public void waitAllThreadComplete(int waitInMillis) {
        boolean waitInterrupted = false;
        for (int i = 0; i < pool.length; i++) {
            if (pool[i] != null && pool[i].isAlive()) {
                try {
                    pool[i].join(waitInMillis);
                } catch (InterruptedException e) {
                    waitInterrupted = true;
                }
            }
        }
        if (waitInterrupted) {
            Thread.currentThread().interrupt();
        }
    }

    public boolean isAllThreadComplete() {
        for (int i = 0; i < pool.length; i++) {
            if (pool[i] != null && pool[i].isAlive()) {
                return false;
            }
        }
        return true;
    }

    public synchronized void interrupt() {
        interrupted = true;
        notifyAll();

        Stream.of(pool).filter(Objects::nonNull).forEach(Thread::interrupt);
    }
}
