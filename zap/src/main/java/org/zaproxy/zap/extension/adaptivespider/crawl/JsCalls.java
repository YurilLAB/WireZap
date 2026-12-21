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

import java.io.BufferedWriter;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.Reader;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;

/**
 * The adapter to {@code wirezap-js-calls}, the Rust program in {@code rust/js-calls} that finds the
 * requests a script builds (calls through wrappers, chunks loaded in loops, handlers that read data
 * attributes). It starts the program once, sends it one script per line and reads one answer per
 * line, and holds no analysis of its own: what the answers mean is the program's, and the crawl's
 * use of them is {@link HttpSources}'.
 *
 * <p>The program is looked for at the path in the system property {@value #PROPERTY}, then in the
 * {@code tools} folder of the installation. After it failed {@value #MAX_FAILURES} times in a row
 * (it stopped, did not answer within {@value #TIMEOUT_MILLIS} ms, or answered what could not be
 * read), the crawl reads scripts with {@link JsExtractor} alone, which runs the same program's
 * {@code extract} mode.
 *
 * <p>Nothing the program does can hold a crawl or fill the heap: the script is written by a thread
 * of its own, so the time limit covers writing it, reading it and answering; an answer longer than
 * {@value #MAX_ANSWER} characters is not read; and a program that fails is killed, and started
 * again for the next script. The program bounds its own memory and time by its limits (see {@code
 * rust/js-calls/README.md}).
 */
final class JsCalls {

    /** The system property that names the program. */
    static final String PROPERTY = "wirezap.jsCalls";

    static final int TIMEOUT_MILLIS = 5000;

    static final int MAX_FAILURES = 3;

    /** The longest script sent, in characters: the program's own limit is 8 MiB. */
    static final int MAX_SOURCE = 4 * 1024 * 1024;

    /**
     * The longest answer read, in characters. The program's answers stay well below it: at most
     * 2,000 requests and templates and 200 summaries, each value at most 64 KiB of text.
     */
    static final int MAX_ANSWER = 32 * 1024 * 1024;

    private static final Logger LOGGER = LogManager.getLogger(JsCalls.class);

    private static final Object EOF = new Object();

    /** In place of an answer that passed {@link #maxAnswer}. */
    private static final Object TOO_LONG = new Object();

    private static volatile JsCalls shared;

    /** A request the program built whole. {@code body} is {@code null} when it is not known. */
    record Call(String kind, String method, String url, String contentType, String body) {}

    /** A piece of a template: text, or the value of the element's attribute {@code value}. */
    record Part(boolean attr, String value) {}

    /** A request a handler builds from the attributes of the element it acts on. */
    record Template(
            String kind,
            List<Part> url,
            List<Part> method,
            List<Part> contentType,
            List<Part> body) {}

    /**
     * What one script builds.
     *
     * @param summaries the summaries of the functions the script names, as JSON, for the scripts of
     *     the same site that follow it.
     */
    record Result(
            List<Call> calls,
            List<Template> templates,
            List<String> summaries,
            boolean truncated) {}

    private final List<String> command;
    private final long timeoutMillis;
    private final int maxAnswer;
    private Process process;
    private BlockingQueue<String> outbox;
    private Thread writer;
    private BlockingQueue<Object> lines;
    private long nextId;
    private int failures;
    private boolean disabled;

    JsCalls(List<String> command) {
        this(command, TIMEOUT_MILLIS);
    }

    JsCalls(List<String> command, long timeoutMillis) {
        this(command, timeoutMillis, MAX_ANSWER);
    }

    JsCalls(List<String> command, long timeoutMillis, int maxAnswer) {
        this.command = List.copyOf(command);
        this.timeoutMillis = timeoutMillis;
        this.maxAnswer = maxAnswer;
    }

    /** The adapter to the installed program, or {@code null} if there is none. */
    static JsCalls shared() {
        JsCalls s = shared;
        if (s != null) {
            return s.disabled ? null : s;
        }
        synchronized (JsCalls.class) {
            if (shared == null) {
                File program = locate(PROPERTY);
                if (program == null) {
                    LOGGER.debug(
                            "Adaptive Spider: wirezap-js-calls not found, scripts are read as text");
                    shared = new JsCalls(List.of());
                    shared.disabled = true;
                } else {
                    JsCalls created = new JsCalls(List.of(program.getAbsolutePath(), "serve"));
                    // The program ends when its input closes; a program that is busy is killed.
                    Runtime.getRuntime()
                            .addShutdownHook(
                                    new Thread(created::stop, "ZAP-AdaptiveSpider-JsCalls-stop"));
                    shared = created;
                }
            }
            return shared.disabled ? null : shared;
        }
    }

    /**
     * The program {@code wirezap-js-calls}: at the path in the system property {@code property}, if
     * set, else in the {@code tools} folder of the installation.
     *
     * @return the program, or {@code null} if it is not there.
     */
    static File locate(String property) {
        String name =
                System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).contains("win")
                        ? "wirezap-js-calls.exe"
                        : "wirezap-js-calls";
        String configured = System.getProperty(property);
        if (configured != null && !configured.isBlank()) {
            File f = new File(configured);
            return f.canExecute() ? f : null;
        }
        String install = Constant.getZapInstall();
        if (install != null) {
            File f = new File(new File(install, "tools"), name);
            if (f.canExecute()) {
                return f;
            }
        }
        return null;
    }

    boolean isDisabled() {
        return disabled;
    }

    /**
     * Analyses one script.
     *
     * @param known the summaries earlier scripts of the same site gave, as JSON.
     * @return what it builds, or {@code null} if the program is not available or failed.
     */
    synchronized Result analyse(String source, List<String> known) {
        if (disabled || source == null || source.isEmpty() || source.length() > MAX_SOURCE) {
            return null;
        }
        try {
            start();
            long id = ++nextId;
            StringBuilder line = new StringBuilder(source.length() + 64);
            line.append("{\"id\":").append(id).append(",\"source\":");
            line.append(Json.write(source));
            line.append(",\"known\":[");
            for (int i = 0; i < known.size(); i++) {
                if (i > 0) {
                    line.append(',');
                }
                // Each is a summary as the program wrote it (JSON), given back as it was.
                line.append(known.get(i));
            }
            line.append("]}\n");
            // Written by the writer thread: a program that does not read cannot hold this one
            // past the time limit.
            outbox.add(line.toString());
            Object answer = lines.poll(timeoutMillis, TimeUnit.MILLISECONDS);
            if (answer == null || answer == EOF || answer == TOO_LONG) {
                return fail(
                        answer == null
                                ? "no answer in time"
                                : answer == EOF
                                        ? "the program stopped"
                                        : "an answer over " + maxAnswer + " characters");
            }
            Result result = parse((String) answer, id);
            if (result == null) {
                return fail("an answer that could not be read");
            }
            failures = 0;
            return result;
        } catch (IOException | RuntimeException e) {
            return fail(e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            stop();
            return null;
        }
    }

    private void start() throws IOException {
        if (process != null && process.isAlive()) {
            return;
        }
        stop();
        ProcessBuilder pb = new ProcessBuilder(command);
        pb.redirectError(ProcessBuilder.Redirect.DISCARD);
        Process started = pb.start();
        process = started;
        BlockingQueue<String> toWrite = new LinkedBlockingQueue<>();
        outbox = toWrite;
        Writer in =
                new BufferedWriter(
                        new OutputStreamWriter(started.getOutputStream(), StandardCharsets.UTF_8));
        writer =
                daemon(
                        () -> {
                            try {
                                while (true) {
                                    in.write(toWrite.take());
                                    in.flush();
                                }
                            } catch (IOException | InterruptedException e) {
                                // The program was stopped.
                            }
                        },
                        "ZAP-AdaptiveSpider-JsCalls-in");
        BlockingQueue<Object> queue = new LinkedBlockingQueue<>();
        lines = queue;
        Reader out = new InputStreamReader(started.getInputStream(), StandardCharsets.UTF_8);
        daemon(() -> readLines(out, queue, maxAnswer), "ZAP-AdaptiveSpider-JsCalls-out");
    }

    private static Thread daemon(Runnable r, String name) {
        Thread t = new Thread(r, name);
        t.setDaemon(true);
        t.start();
        return t;
    }

    /**
     * Reads the program's answers, one a line, until it stops: then {@link #EOF}. A line longer
     * than {@code max} characters ends the reading with {@link #TOO_LONG}, so what the program
     * writes holds at most that much of the heap.
     */
    static void readLines(Reader out, BlockingQueue<Object> queue, int max) {
        StringBuilder line = new StringBuilder();
        char[] buf = new char[8192];
        try (out) {
            int n;
            while ((n = out.read(buf)) != -1) {
                int from = 0;
                for (int i = 0; i < n; i++) {
                    if (buf[i] == '\n') {
                        line.append(buf, from, i - from);
                        if (line.length() > max) {
                            queue.add(TOO_LONG);
                            return;
                        }
                        int end = line.length();
                        if (end > 0 && line.charAt(end - 1) == '\r') {
                            line.setLength(end - 1);
                        }
                        queue.add(line.toString());
                        line.setLength(0);
                        from = i + 1;
                    }
                }
                line.append(buf, from, n - from);
                if (line.length() > max) {
                    queue.add(TOO_LONG);
                    return;
                }
            }
        } catch (IOException e) {
            // The program was stopped.
        }
        queue.add(EOF);
    }

    private Result fail(String why) {
        failures++;
        stop();
        if (failures >= MAX_FAILURES) {
            disabled = true;
            LOGGER.warn(
                    "Adaptive Spider: wirezap-js-calls failed {} times in a row ({}), scripts are"
                            + " read as text from now on",
                    failures,
                    why);
        } else {
            LOGGER.debug("Adaptive Spider: wirezap-js-calls failed: {}", why);
        }
        return null;
    }

    synchronized void stop() {
        if (writer != null) {
            writer.interrupt();
            writer = null;
        }
        if (process != null) {
            Process p = process;
            process = null;
            p.destroyForcibly();
            try {
                // Killed at once; waited for, so that none is left running when a crawl ends.
                p.waitFor(2, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    static Result parse(String line, long id) {
        Map<String, Object> answer;
        try {
            answer = Json.object(Json.parse(line));
        } catch (IllegalArgumentException e) {
            return null;
        }
        if (Json.number(answer.get("id"), -1) != id) {
            return null;
        }
        Map<String, Object> analysis = Json.object(answer.get("analysis"));
        if (analysis.isEmpty()) {
            return null;
        }
        List<Call> calls = new ArrayList<>();
        for (Object o : Json.array(analysis.get("requests"))) {
            Map<String, Object> r = Json.object(o);
            String kind = Json.string(r.get("kind"));
            String method = Json.string(r.get("method"));
            String url = Json.string(r.get("url"));
            if (kind == null || method == null || url == null) {
                return null;
            }
            String ct = Json.string(r.get("contentType"));
            calls.add(
                    new Call(kind, method, url, ct == null ? "" : ct, Json.string(r.get("body"))));
        }
        List<Template> templates = new ArrayList<>();
        for (Object o : Json.array(analysis.get("datasets"))) {
            Map<String, Object> d = Json.object(o);
            String kind = Json.string(d.get("kind"));
            if (kind == null) {
                return null;
            }
            templates.add(
                    new Template(
                            kind,
                            parts(d.get("url")),
                            parts(d.get("method")),
                            parts(d.get("contentType")),
                            parts(d.get("body"))));
        }
        List<String> summaries = new ArrayList<>();
        for (Object o : Json.array(analysis.get("summaries"))) {
            // Kept as the program wrote it, to give back with a later script.
            summaries.add(Json.write(o));
        }
        return new Result(
                calls, templates, summaries, Boolean.TRUE.equals(analysis.get("truncated")));
    }

    private static List<Part> parts(Object o) {
        List<Part> out = new ArrayList<>();
        for (Object p : Json.array(o)) {
            Map<String, Object> m = Json.object(p);
            String text = Json.string(m.get("text"));
            String attr = Json.string(m.get("attr"));
            if (attr != null) {
                out.add(new Part(true, attr));
            } else if (text != null) {
                out.add(new Part(false, text));
            }
        }
        return out;
    }

    /**
     * Fills a template in from an element's attributes.
     *
     * @return the text, or {@code null} if the element lacks an attribute it reads.
     */
    static String fill(List<Part> parts, Map<String, String> attributes) {
        StringBuilder sb = new StringBuilder();
        for (Part p : parts) {
            if (!p.attr()) {
                sb.append(p.value());
                continue;
            }
            String v = attributes.get(p.value());
            if (v == null) {
                return null;
            }
            sb.append(v);
        }
        return sb.toString();
    }

    /** The summaries kept for one crawl, by origin: the latest of each name, bounded. */
    static final class Known {
        static final int MAX_PER_ORIGIN = 200;
        static final int MAX_ORIGINS = 64;
        static final int MAX_CHARS_PER_ORIGIN = 512 * 1024;

        private final Map<String, Map<String, String>> byOrigin = new LinkedHashMap<>();

        synchronized List<String> get(String origin) {
            Map<String, String> m = byOrigin.get(origin);
            return m == null ? List.of() : new ArrayList<>(m.values());
        }

        /**
         * Keeps a site's summaries by name, within the limits.
         *
         * @return whether one was new or changed: the site's scripts read before it may make calls
         *     through it.
         */
        synchronized boolean add(String origin, List<String> summaries) {
            if (summaries.isEmpty()) {
                return false;
            }
            Map<String, String> m = byOrigin.get(origin);
            if (m == null) {
                if (byOrigin.size() >= MAX_ORIGINS) {
                    return false;
                }
                m = new LinkedHashMap<>();
                byOrigin.put(origin, m);
            }
            int chars = m.values().stream().mapToInt(String::length).sum();
            boolean changed = false;
            for (String s : summaries) {
                String name;
                try {
                    name = Json.string(Json.object(Json.parse(s)).get("name"));
                } catch (IllegalArgumentException e) {
                    continue;
                }
                if (name == null) {
                    continue;
                }
                String before = m.get(name);
                if (s.equals(before)) {
                    continue;
                }
                int grown = chars - (before == null ? 0 : before.length()) + s.length();
                if ((before == null && m.size() >= MAX_PER_ORIGIN)
                        || grown > MAX_CHARS_PER_ORIGIN) {
                    continue;
                }
                m.put(name, s);
                chars = grown;
                changed = true;
            }
            return changed;
        }
    }
}
