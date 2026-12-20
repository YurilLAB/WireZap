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

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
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
 * {@code tools} folder of the installation. Without it, or after it failed {@value #MAX_FAILURES}
 * times in a row (it stopped, did not answer within {@value #TIMEOUT_MILLIS} ms, or answered what
 * could not be read), the crawl reads scripts with {@link JsExtractor} alone.
 */
final class JsCalls {

    /** The system property that names the program. */
    static final String PROPERTY = "wirezap.jsCalls";

    static final int TIMEOUT_MILLIS = 5000;

    static final int MAX_FAILURES = 3;

    /** The longest script sent, in characters: the program's own limit is 8 MiB. */
    static final int MAX_SOURCE = 4 * 1024 * 1024;

    private static final Logger LOGGER = LogManager.getLogger(JsCalls.class);

    private static final Object EOF = new Object();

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
    private Process process;
    private Writer in;
    private BlockingQueue<Object> lines;
    private long nextId;
    private int failures;
    private boolean disabled;

    JsCalls(List<String> command) {
        this(command, TIMEOUT_MILLIS);
    }

    JsCalls(List<String> command, long timeoutMillis) {
        this.command = List.copyOf(command);
        this.timeoutMillis = timeoutMillis;
    }

    /** The adapter to the installed program, or {@code null} if there is none. */
    static JsCalls shared() {
        JsCalls s = shared;
        if (s != null) {
            return s.disabled ? null : s;
        }
        synchronized (JsCalls.class) {
            if (shared == null) {
                File program = locate();
                if (program == null) {
                    LOGGER.debug(
                            "Adaptive Spider: wirezap-js-calls not found, scripts are read as text");
                    shared = new JsCalls(List.of());
                    shared.disabled = true;
                } else {
                    shared = new JsCalls(List.of(program.getAbsolutePath(), "serve"));
                }
            }
            return shared.disabled ? null : shared;
        }
    }

    private static File locate() {
        String name =
                System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).contains("win")
                        ? "wirezap-js-calls.exe"
                        : "wirezap-js-calls";
        String configured = System.getProperty(PROPERTY);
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
            in.write(line.toString());
            in.flush();
            Object answer = lines.poll(timeoutMillis, TimeUnit.MILLISECONDS);
            if (answer == null || answer == EOF) {
                return fail(answer == null ? "no answer in time" : "the program stopped");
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
        ProcessBuilder pb = new ProcessBuilder(command);
        pb.redirectError(ProcessBuilder.Redirect.DISCARD);
        process = pb.start();
        in = new OutputStreamWriter(process.getOutputStream(), StandardCharsets.UTF_8);
        BlockingQueue<Object> queue = new LinkedBlockingQueue<>();
        lines = queue;
        BufferedReader out =
                new BufferedReader(
                        new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8));
        Thread reader =
                new Thread(
                        () -> {
                            try {
                                String l;
                                while ((l = out.readLine()) != null) {
                                    queue.add(l);
                                }
                            } catch (IOException e) {
                                // The program was stopped.
                            }
                            queue.add(EOF);
                        },
                        "ZAP-AdaptiveSpider-JsCalls");
        reader.setDaemon(true);
        reader.start();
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
        if (process != null) {
            process.destroyForcibly();
            process = null;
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

        synchronized void add(String origin, List<String> summaries) {
            if (summaries.isEmpty()) {
                return;
            }
            Map<String, String> m = byOrigin.get(origin);
            if (m == null) {
                if (byOrigin.size() >= MAX_ORIGINS) {
                    return;
                }
                m = new LinkedHashMap<>();
                byOrigin.put(origin, m);
            }
            int chars = m.values().stream().mapToInt(String::length).sum();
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
                int grown = chars - (before == null ? 0 : before.length()) + s.length();
                if ((before == null && m.size() >= MAX_PER_ORIGIN)
                        || grown > MAX_CHARS_PER_ORIGIN) {
                    continue;
                }
                m.put(name, s);
                chars = grown;
            }
        }
    }
}
