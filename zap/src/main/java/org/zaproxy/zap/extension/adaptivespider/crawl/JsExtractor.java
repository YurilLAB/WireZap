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
package org.zaproxy.zap.extension.adaptivespider.crawl;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Reads scripts for the crawl with {@code wirezap-js-calls extract}, the reader written in Rust
 * ({@code rust/js-calls/src/extract.rs}): the endpoints where scripts use them (fetch, axios,
 * jQuery, XMLHttpRequest.open, location assignments, window.open), path-like string literals and
 * source maps. Non-GET calls, and calls whose method cannot be told, are listed and not followed.
 *
 * <p>This class reads nothing itself. It sends the scripts of a page to the program in one request,
 * in UTF-16 as the crawl holds them, and passes what the program found to the crawl in order. When
 * a copy of the program starts, it is sent this JVM's character classes (whitespace, letters,
 * identifier characters, the word characters of {@code \b}), so it finds what the Java reader it
 * replaced found on the same JVM.
 *
 * <p>The program is looked for at the path in the system property {@value #PROPERTY}, then in the
 * {@code tools} folder of the installation. Up to {@link #MAX_READERS} copies run, one for each
 * crawl thread that reads at the same time. A copy that does not answer within its time limit is
 * killed; copies that ended while they waited are passed over, and none of them counts as a
 * failure. After {@value #MAX_FAILURES} failures in a row the reader rests for {@link
 * #PAUSE_MILLIS} ms and is then tried again; each further failure in a row doubles the rest, up to
 * {@link #MAX_PAUSE_MILLIS} ms, and a page read starts the count again. A missing program is looked
 * for again every {@link #LOOK_AGAIN_MILLIS} ms, so installing it needs no restart. While the
 * program is missing or the reader rests, scripts are not read, and each page whose scripts were
 * not read records a gap that says why. Copies that still run when ZAP exits are stopped.
 */
final class JsExtractor {

    /** The longest literal read, in characters: a longer one is counted and not read. */
    static final int MAX_LITERAL = 2048;

    /** The system property that names the program. */
    static final String PROPERTY = "wirezap.jsExtract";

    /** The failures in a row after which the reader rests. */
    static final int MAX_FAILURES = 3;

    /** The first rest after {@value #MAX_FAILURES} failures in a row. */
    static final long PAUSE_MILLIS = 60_000;

    /** The longest rest: each failure after a rest doubles the rest, up to this. */
    static final long MAX_PAUSE_MILLIS = 15 * 60_000;

    /** How often a missing program is looked for again. */
    static final long LOOK_AGAIN_MILLIS = 60_000;

    /** The first rest in use: {@link #PAUSE_MILLIS}, shorter in tests. */
    static volatile long pauseMillis = PAUSE_MILLIS;

    /** How often a missing program is looked for: {@link #LOOK_AGAIN_MILLIS}, shorter in tests. */
    static volatile long lookAgainMillis = LOOK_AGAIN_MILLIS;

    /** The time limit of a request: this much, and {@link #MILLIS_PER_MIB} for each MiB sent. */
    static final long TIMEOUT_MILLIS = 10_000;

    static final long MILLIS_PER_MIB = 1_000;

    /** The time limit in use: {@link #TIMEOUT_MILLIS}, shorter in tests. */
    static volatile long timeoutMillis = TIMEOUT_MILLIS;

    /** The most copies of the program that run at the same time. */
    static final int MAX_READERS =
            Math.max(1, Math.min(8, Runtime.getRuntime().availableProcessors()));

    private static final Logger LOGGER = LogManager.getLogger(JsExtractor.class);

    private static final byte[] MAGIC = {'W', 'Z', 'J', 'X'};
    private static final int VERSION = 1;
    private static final int LINK = 1;
    private static final int NOTE = 2;
    private static final int LATIN_1 = 0;
    private static final int UTF_16 = 1;

    /** The longest text in an answer: addresses are at most {@link #MAX_LITERAL} characters. */
    private static final int MAX_ANSWER_TEXT = 4 * MAX_LITERAL;

    private static final Semaphore SLOTS = new Semaphore(MAX_READERS);
    private static final ConcurrentLinkedDeque<Reader> IDLE = new ConcurrentLinkedDeque<>();
    private static final Set<Reader> RUNNING = ConcurrentHashMap.newKeySet();
    private static final AtomicInteger FAILURES = new AtomicInteger();

    private static final String MISSING =
            "wirezap-js-calls, the reader of scripts, is not installed";

    /** Why the reader rests, or {@code null} while it reads. */
    private static volatile String resting;

    /** When the rest ends, in {@link System#nanoTime()}: guarded by the class. */
    private static long restEnds;

    private static volatile File program;

    /** Whether, and when, the program was looked for: guarded by the class. */
    private static boolean looked;

    private static long lookedAt;

    private static boolean hooked;

    /**
     * Stops the copies when ZAP exits, registered when the first copy starts: a copy busy with a
     * script does not see its input end, and would run on without ZAP.
     */
    static final Thread STOP_AT_EXIT =
            new Thread(JsExtractor::stopAll, "ZAP-AdaptiveSpider-JsExtract-stop");

    private JsExtractor() {}

    /**
     * Reports the script's endpoints and path literals.
     *
     * @return the number of string literals too long to read (over {@link #MAX_LITERAL}).
     */
    static int extract(CanonicalUrl base, String js, DiscoverySource.Sink sink) {
        return extract(base, Collections.singletonList(js), sink);
    }

    /**
     * Reports the endpoints and path literals of each script, in order, as one request to the
     * program: the inline scripts and handlers of a page cost one round trip.
     *
     * @return the number of string literals too long to read (over {@link #MAX_LITERAL}).
     */
    static int extract(CanonicalUrl base, List<String> scripts, DiscoverySource.Sink sink) {
        List<String> read = new ArrayList<>(scripts.size());
        for (String script : scripts) {
            if (script != null && !script.isEmpty()) {
                read.add(script);
            }
        }
        if (read.isEmpty()) {
            return 0;
        }
        List<Finding> findings = new ArrayList<>();
        int longLiterals;
        try {
            longLiterals = read(read, findings);
        } catch (Unread e) {
            sink.gap("error", base.getRequestUrl(), "scripts not read: " + e.getMessage());
            return 0;
        }
        for (Finding f : findings) {
            if (f.link()) {
                sink.link(base, f.reference(), Lead.SOURCE_JS, "", f.detail());
            } else {
                sink.note(base, f.reference(), f.method(), Lead.SOURCE_JS, f.detail());
            }
        }
        return longLiterals;
    }

    /** A finding of the program: a link to request, or a note with its method and reason. */
    private record Finding(boolean link, String reference, String method, String detail) {}

    /** Scripts were not read: the message says why. */
    private static final class Unread extends Exception {
        private static final long serialVersionUID = 1L;

        Unread(String message) {
            super(message, null, false, false);
        }
    }

    private static int read(List<String> scripts, List<Finding> findings) throws Unread {
        File exe = program();
        boolean replace = true;
        while (true) {
            String why = resting();
            if (why != null) {
                throw new Unread(why);
            }
            SLOTS.acquireUninterruptibly();
            Reader r = idle();
            boolean idle = r != null;
            boolean keep = false;
            try {
                if (r == null) {
                    r = Reader.start(exe);
                }
                findings.clear();
                int longLiterals = r.read(scripts, findings);
                FAILURES.set(0);
                keep = true;
                return longLiterals;
            } catch (IOException e) {
                if (idle && replace && !r.timedOut) {
                    // A copy that ended just as it was given the request is replaced once.
                    replace = false;
                    continue;
                }
                throw failed(e);
            } finally {
                if (r != null) {
                    if (keep) {
                        IDLE.offerFirst(r);
                    } else {
                        r.stop();
                    }
                }
                SLOTS.release();
            }
        }
    }

    /**
     * The next waiting copy that still runs, or {@code null}. Copies that ended while they waited
     * (killed by the system, or after the computer slept) are stopped and passed over: none of them
     * counts as a failure, so a page is not left unread for them.
     */
    private static Reader idle() {
        for (Reader r = IDLE.pollFirst(); r != null; r = IDLE.pollFirst()) {
            if (r.process.isAlive()) {
                return r;
            }
            r.stop();
        }
        return null;
    }

    /** Whether the program is installed, for a crawl to say before it starts. */
    static boolean installed() {
        return JsCalls.locate(PROPERTY) != null;
    }

    /**
     * The program, looked for at the first page and, while it is missing, again every {@link
     * #lookAgainMillis} ms.
     */
    private static File program() throws Unread {
        File p = program;
        if (p != null) {
            return p;
        }
        synchronized (JsExtractor.class) {
            long now = System.nanoTime();
            if (program == null
                    && (!looked
                            || now - lookedAt >= TimeUnit.MILLISECONDS.toNanos(lookAgainMillis))) {
                program = JsCalls.locate(PROPERTY);
                if (program == null && !looked) {
                    LOGGER.warn(
                            "Adaptive Spider: wirezap-js-calls not found, scripts are not read until"
                                    + " it is installed (looked for again every {} s)",
                            lookAgainMillis / 1000);
                } else if (program != null && looked) {
                    LOGGER.info(
                            "Adaptive Spider: wirezap-js-calls found at {}, scripts are read",
                            program);
                }
                looked = true;
                lookedAt = now;
            }
            if (program == null) {
                throw new Unread(MISSING);
            }
            return program;
        }
    }

    /**
     * How long the reader rests after {@code failures} failures in a row: {@link #pauseMillis}
     * after {@value #MAX_FAILURES}, doubled for each one more, up to {@link #MAX_PAUSE_MILLIS}.
     */
    static long rest(int failures) {
        int doublings = Math.min(Math.max(0, failures - MAX_FAILURES), 30);
        return Math.min(MAX_PAUSE_MILLIS, pauseMillis << doublings);
    }

    /** Why the reader rests, or {@code null} when it reads: a rest that is over ends here. */
    private static String resting() {
        if (resting == null) {
            return null;
        }
        synchronized (JsExtractor.class) {
            if (resting != null && System.nanoTime() - restEnds >= 0) {
                // One more failure in a row rests it again, for longer.
                resting = null;
                LOGGER.info("Adaptive Spider: the reader of scripts is tried again");
            }
            return resting;
        }
    }

    private static Unread failed(IOException e) {
        int failures = FAILURES.incrementAndGet();
        LOGGER.warn(
                "Adaptive Spider: the reader of scripts failed ({} in a row): {}",
                failures,
                e.getMessage());
        if (failures < MAX_FAILURES) {
            return new Unread("the reader of scripts failed (" + e.getMessage() + ")");
        }
        long rest = rest(failures);
        String why =
                "the reader of scripts failed "
                        + failures
                        + " times in a row and rests for "
                        + (rest < 1000 ? rest + " ms" : rest / 1000 + " s")
                        + " (last: "
                        + e.getMessage()
                        + ")";
        synchronized (JsExtractor.class) {
            restEnds = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(rest);
            resting = why;
        }
        stopIdle();
        return new Unread(why);
    }

    private static void stopIdle() {
        for (Reader r = IDLE.pollFirst(); r != null; r = IDLE.pollFirst()) {
            r.stop();
        }
    }

    /** Stops every copy, waiting or busy: a busy one's request fails at once. */
    private static void stopAll() {
        RUNNING.forEach(Reader::stop);
    }

    /**
     * Stops every copy, forgets the failures and looks for the program again, as when ZAP starts:
     * for tests. The stop at exit is registered again with the next copy.
     */
    static void reset() {
        synchronized (JsExtractor.class) {
            stopAll();
            if (hooked) {
                Runtime.getRuntime().removeShutdownHook(STOP_AT_EXIT);
                hooked = false;
            }
            FAILURES.set(0);
            resting = null;
            restEnds = 0;
            program = null;
            looked = false;
            lookedAt = 0;
        }
    }

    /** The copies of the program kept, waiting or busy, until each is stopped: for tests. */
    static int copies() {
        return RUNNING.size();
    }

    /** The processes of the copies kept: for tests. */
    static List<ProcessHandle> processes() {
        return RUNNING.stream().map(r -> r.process.toHandle()).toList();
    }

    private static synchronized void hook() {
        if (!hooked) {
            Runtime.getRuntime().addShutdownHook(STOP_AT_EXIT);
            hooked = true;
        }
    }

    private interface Io<T> {
        T run() throws IOException;
    }

    /** One copy of the program. */
    private static final class Reader {
        private static final ScheduledExecutorService WATCHDOG =
                Executors.newSingleThreadScheduledExecutor(
                        r -> {
                            Thread t = new Thread(r, "ZAP-AdaptiveSpider-JsExtract-watchdog");
                            t.setDaemon(true);
                            return t;
                        });

        private final Process process;
        private final OutputStream out;
        private final InputStream in;
        private final char[] chars = new char[8192];
        private final byte[] bytes = new byte[2 * 8192];
        private volatile boolean timedOut;

        private Reader(Process process) {
            this.process = process;
            this.out = process.getOutputStream();
            this.in = new BufferedInputStream(process.getInputStream(), 1 << 16);
        }

        static Reader start(File program) throws IOException {
            hook();
            Process process =
                    new ProcessBuilder(program.getAbsolutePath(), "extract")
                            .redirectError(ProcessBuilder.Redirect.DISCARD)
                            .start();
            Reader r = new Reader(process);
            RUNNING.add(r);
            boolean started = false;
            try {
                r.within(
                        timeoutMillis,
                        () -> {
                            r.out.write(Tables.BYTES);
                            r.out.flush();
                            byte[] answer = r.in.readNBytes(8);
                            if (answer.length != 8
                                    || !Arrays.equals(answer, 0, 4, MAGIC, 0, 4)
                                    || r.readInt(answer, 4) != VERSION) {
                                throw new IOException("not a reader of this version: " + program);
                            }
                            return null;
                        });
                started = true;
                return r;
            } finally {
                if (!started) {
                    r.stop();
                }
            }
        }

        int read(List<String> scripts, List<Finding> findings) throws IOException {
            long sent = 0;
            for (String s : scripts) {
                sent += 2L * s.length();
            }
            long limit = timeoutMillis + MILLIS_PER_MIB * (sent >> 20);
            return within(
                    limit,
                    () -> {
                        writeInt(scripts.size());
                        for (String s : scripts) {
                            write(s);
                        }
                        out.flush();
                        int longLiterals = 0;
                        for (String s : scripts) {
                            longLiterals += readInt();
                            int count = readInt();
                            if (count < 0 || count > s.length()) {
                                throw new IOException("unreadable answer");
                            }
                            for (int i = 0; i < count; i++) {
                                int kind = in.read();
                                if (kind != LINK && kind != NOTE) {
                                    throw new IOException("unreadable answer");
                                }
                                String reference = readText();
                                String method = readText();
                                String detail = readText();
                                findings.add(new Finding(kind == LINK, reference, method, detail));
                            }
                        }
                        return longLiterals;
                    });
        }

        private <T> T within(long millis, Io<T> io) throws IOException {
            ScheduledFuture<?> kill =
                    WATCHDOG.schedule(
                            () -> {
                                timedOut = true;
                                process.destroyForcibly();
                            },
                            millis,
                            TimeUnit.MILLISECONDS);
            try {
                return io.run();
            } catch (IOException e) {
                if (timedOut) {
                    throw new IOException("no answer within " + millis + " ms", e);
                }
                throw e;
            } finally {
                kill.cancel(false);
            }
        }

        /**
         * Writes a script as its length and its chunks of {@code chars.length} characters: one byte
         * each when all of a chunk's characters are up to U+00FF, as in most scripts, else two
         * (UTF-16).
         */
        private void write(String s) throws IOException {
            int n = s.length();
            writeInt(n);
            for (int from = 0; from < n; from += chars.length) {
                int to = Math.min(n, from + chars.length);
                int length = to - from;
                s.getChars(from, to, chars, 0);
                boolean latin1 = true;
                for (int i = 0; i < length && latin1; i++) {
                    latin1 = chars[i] <= 0xff;
                }
                int b = 0;
                if (latin1) {
                    out.write(LATIN_1);
                    for (int i = 0; i < length; i++) {
                        bytes[b++] = (byte) chars[i];
                    }
                } else {
                    out.write(UTF_16);
                    for (int i = 0; i < length; i++) {
                        char c = chars[i];
                        bytes[b++] = (byte) c;
                        bytes[b++] = (byte) (c >>> 8);
                    }
                }
                out.write(bytes, 0, b);
            }
        }

        private void writeInt(int v) throws IOException {
            out.write(v);
            out.write(v >>> 8);
            out.write(v >>> 16);
            out.write(v >>> 24);
        }

        private int readInt() throws IOException {
            byte[] b = in.readNBytes(4);
            if (b.length != 4) {
                throw new EOFException("the reader of scripts stopped");
            }
            return readInt(b, 0);
        }

        private int readInt(byte[] b, int at) {
            return (b[at] & 0xff)
                    | (b[at + 1] & 0xff) << 8
                    | (b[at + 2] & 0xff) << 16
                    | (b[at + 3] & 0xff) << 24;
        }

        private String readText() throws IOException {
            int n = readInt();
            if (n < 0 || n > MAX_ANSWER_TEXT) {
                throw new IOException("unreadable answer");
            }
            if (n == 0) {
                return "";
            }
            byte[] b = in.readNBytes(2 * n);
            if (b.length != 2 * n) {
                throw new EOFException("the reader of scripts stopped");
            }
            char[] text = new char[n];
            for (int i = 0; i < n; i++) {
                text[i] = (char) ((b[2 * i] & 0xff) | (b[2 * i + 1] & 0xff) << 8);
            }
            return new String(text);
        }

        void stop() {
            RUNNING.remove(this);
            IDLE.remove(this);
            process.destroyForcibly();
        }
    }

    /**
     * This JVM's character classes, as the program reads them: see {@code JavaChars::read} in
     * {@code rust/js-calls/src/extract.rs}.
     */
    static final class Tables {
        static final byte[] BYTES = build();

        private Tables() {}

        private interface CharTest {
            boolean test(char c);
        }

        private static byte[] build() {
            var out = new ByteArrayOutputStream(64 * 1024);
            out.writeBytes(MAGIC);
            writeInt(out, VERSION);
            out.write(unicodeWord() ? 1 : 0);
            out.writeBytes(set(c -> Character.isWhitespace(c)));
            out.writeBytes(set(c -> Character.isJavaIdentifierPart(c)));
            out.writeBytes(set(c -> Character.isJavaIdentifierStart(c)));
            out.writeBytes(set(c -> Character.isLetter(c)));
            out.writeBytes(set(c -> Character.isLetterOrDigit(c)));
            out.writeBytes(set(c -> Character.getType(c) == Character.NON_SPACING_MARK));
            List<int[]> ranges = new ArrayList<>();
            for (int cp = Character.MIN_SUPPLEMENTARY_CODE_POINT;
                    cp <= Character.MAX_CODE_POINT;
                    cp++) {
                if (Character.isLetterOrDigit(cp)) {
                    int[] last = ranges.isEmpty() ? null : ranges.get(ranges.size() - 1);
                    if (last != null && last[1] == cp - 1) {
                        last[1] = cp;
                    } else {
                        ranges.add(new int[] {cp, cp});
                    }
                }
            }
            writeInt(out, ranges.size());
            for (int[] r : ranges) {
                writeInt(out, r[0]);
                writeInt(out, r[1]);
            }
            var upper = new ByteArrayOutputStream();
            int entries = 0;
            for (int c = 0; c <= Character.MAX_VALUE; c++) {
                if (Character.isSurrogate((char) c)) {
                    continue;
                }
                String up = String.valueOf((char) c).toUpperCase(Locale.ROOT);
                if (isUpperAscii(up)) {
                    writeInt(upper, c);
                    upper.write(up.length());
                    for (int i = 0; i < up.length(); i++) {
                        upper.write(up.charAt(i));
                    }
                    entries++;
                }
            }
            writeInt(out, entries);
            out.writeBytes(upper.toByteArray());
            return out.toByteArray();
        }

        /**
         * Whether {@code \b} counts every letter and digit as a word character (Java 18 and older).
         */
        static boolean unicodeWord() {
            return !Pattern.compile("\\bx").matcher("\u00e9x").find();
        }

        static boolean isUpperAscii(String s) {
            if (s.isEmpty() || s.length() > 255) {
                return false;
            }
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                if (c < 'A' || c > 'Z') {
                    return false;
                }
            }
            return true;
        }

        private static byte[] set(CharTest test) {
            byte[] set = new byte[0x10000 / 8];
            for (int c = 0; c <= Character.MAX_VALUE; c++) {
                if (test.test((char) c)) {
                    set[c >> 3] |= (byte) (1 << (c & 7));
                }
            }
            return set;
        }

        private static void writeInt(ByteArrayOutputStream out, int v) {
            out.write(v);
            out.write(v >>> 8);
            out.write(v >>> 16);
            out.write(v >>> 24);
        }
    }
}
