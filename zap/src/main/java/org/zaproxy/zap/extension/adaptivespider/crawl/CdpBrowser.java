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
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.WebSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.UserPrincipal;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * A headless Chrome, Chromium or Edge driven over the DevTools protocol for the browser source.
 *
 * <p>The browser cannot reach the network by itself: it is started with a proxy of our own that
 * closes every connection it gets, even for loopback addresses, so a request the browser source
 * does not answer (a WebSocket, a service worker, the browser's own background requests) fails
 * without leaving the machine. The source answers or refuses each page request itself (Fetch
 * domain, request stage).
 *
 * <p>Not thread safe: one thread calls it, and events are handled on that thread while it waits for
 * a command's answer or {@link #pump pumps}.
 */
final class CdpBrowser implements AutoCloseable {

    private static final Logger LOGGER = LogManager.getLogger(CdpBrowser.class);

    private static final Pattern DEVTOOLS_LINE =
            Pattern.compile("DevTools listening on (ws://\\S+)");

    /** A message larger than this from the browser is dropped (its command times out). */
    static final int MAX_MESSAGE_CHARS = 64 * 1024 * 1024;

    /** Events handled inside events (a fulfilment while a fulfilment waits) up to this depth. */
    private static final int MAX_NESTING = 16;

    private static final String CLOSED = "\u0000closed";

    /** Handles an event; it may send commands. */
    interface EventHandler {
        void onEvent(String method, Map<String, Object> params, String sessionId)
                throws IOException;
    }

    /** The connection to the browser ended, or the browser stopped. */
    static class ClosedException extends IOException {
        private static final long serialVersionUID = 1L;

        ClosedException(String message) {
            super(message);
        }
    }

    /** A command got no answer in time. */
    static class NoAnswerException extends IOException {
        private static final long serialVersionUID = 1L;

        NoAnswerException(String message) {
            super(message);
        }
    }

    /** The browser answered a command with an error. */
    static class ProtocolException extends IOException {
        private static final long serialVersionUID = 1L;

        ProtocolException(String message) {
            super(message);
        }
    }

    private final Process process;
    private final Path profile;
    private final ServerSocket refusingProxy;
    private final Deque<String> stderrTail;
    private WebSocket socket;
    private final BlockingQueue<String> inbox = new LinkedBlockingQueue<>();
    private final Deque<Map<String, Object>> deferred = new ArrayDeque<>();
    private EventHandler handler = (m, p, s) -> {};
    private long nextId;

    /** Commands waiting for their answer: an inner wait keeps an outer command's answer. */
    private final java.util.Set<Long> waiting = new java.util.HashSet<>();

    private final Map<Long, Map<String, Object>> answers = new java.util.HashMap<>();

    private int nesting;
    private volatile boolean closed;
    private final boolean sandboxed;

    /**
     * Stops the browser and removes its profile if the JVM ends without {@link #close()} (ZAP exits
     * or is stopped while a crawl runs). Taken away by {@link #close()}.
     */
    private final Thread shutdownHook;

    private CdpBrowser(
            Process process,
            Path profile,
            ServerSocket refusingProxy,
            Deque<String> stderrTail,
            boolean sandboxed) {
        this.process = process;
        this.profile = profile;
        this.refusingProxy = refusingProxy;
        this.stderrTail = stderrTail;
        this.sandboxed = sandboxed;
        this.shutdownHook = new Thread(this::stopNow, "ZAP-AdaptiveSpider-browser-cleanup");
        try {
            Runtime.getRuntime().addShutdownHook(shutdownHook);
        } catch (IllegalStateException e) {
            // The JVM is ending already: close() cleans up.
        }
    }

    /** What the shutdown hook does: kill the browser's process tree now and remove its profile. */
    private void stopNow() {
        closed = true;
        process.descendants().forEach(ProcessHandle::destroyForcibly);
        process.destroyForcibly();
        try {
            process.waitFor(2, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        closeQuietly(refusingProxy);
        deleteTree(profile);
    }

    /** For tests: the shutdown hook. */
    Thread shutdownHook() {
        return shutdownHook;
    }

    static final String PROFILE_PREFIX = "wirezap-browser-";

    /**
     * WebRTC may use no UDP, only TCP through the browser's proxy, which refuses every connection:
     * a layer pages cannot reach, under {@link BrowserSource#WEBRTC_GUARD}. (Chrome 159 ignores
     * {@code --force-webrtc-ip-handling-policy}; this switch stops STUN packets to a local server.)
     */
    static final String WEBRTC_POLICY = "--webrtc-ip-handling-policy=disable_non_proxied_udp";

    /** For tests: false starts the browser without {@link #WEBRTC_POLICY}. */
    static volatile boolean webRtcPolicy = true;

    /**
     * Run by a POSIX shell, with the profile then the browser's command as arguments: starts the
     * browser and, once the end of its standard input that ZAP holds closes (ZAP ended in any way,
     * killed included, when no shutdown hook runs), stops it. When the browser ends, its profile is
     * removed. ZAP never writes to that input.
     */
    static final String WATCHER =
            "p=$1; shift; exec 3<&0; \"$@\" </dev/null 3<&- & c=$!; exec 2>/dev/null; "
                    + "( while read -r _ <&3; do :; done; kill -TERM \"$c\"; sleep 5;"
                    + " kill -KILL \"$c\" ) </dev/null & w=$!; exec 3<&-; "
                    + "wait \"$c\"; kill \"$w\"; rm -rf -- \"$p\" || { sleep 1; rm -rf -- \"$p\"; }";

    /** The shell that runs {@link #WATCHER}, or {@code null} (Windows: the next launch sweeps). */
    static Path watcherShell() {
        Path sh = Path.of("/bin/sh");
        return !System.getProperty("os.name", "").startsWith("Windows") && Files.isExecutable(sh)
                ? sh
                : null;
    }

    /** In a profile: the process that started its browser, as "pid start-millis". */
    static final String OWNER_FILE = "wirezap-owner";

    static String owner(ProcessHandle process) {
        return process.pid()
                + " "
                + process.info().startInstant().map(java.time.Instant::toEpochMilli).orElse(0L);
    }

    /**
     * Removes the browser profiles in {@code dir} whose owner has ended without removing them (a
     * killed ZAP), and stops the browser processes still using them. Only processes of this user
     * started with that exact {@code --user-data-dir} are stopped; a profile without an owner is
     * left alone.
     *
     * <p>{@code dir} is usually a temporary directory other users can write to, so a profile is
     * removed only if it is a directory (not a link to one) that {@code user} owns and no one else
     * can write to, with a regular owner file: another user cannot then change what is under it
     * while it is removed.
     *
     * @param user the user ZAP runs as (the owner of the profile it has just made).
     * @return the profiles removed.
     */
    static int sweepStale(Path dir, UserPrincipal user) {
        int removed = 0;
        try (java.util.stream.Stream<Path> entries = Files.list(dir)) {
            for (Path profile :
                    entries.filter(p -> p.getFileName().toString().startsWith(PROFILE_PREFIX))
                            .collect(java.util.stream.Collectors.toList())) {
                if (!ownPrivateDirectory(profile, user)) {
                    continue;
                }
                Path ownerFile = profile.resolve(OWNER_FILE);
                String owner;
                try {
                    if (!Files.isRegularFile(ownerFile, LinkOption.NOFOLLOW_LINKS)) {
                        continue;
                    }
                    owner = Files.readString(ownerFile).trim();
                } catch (IOException e) {
                    continue;
                }
                if (ownerAlive(owner)) {
                    continue;
                }
                String flag = "--user-data-dir=" + profile.toAbsolutePath();
                java.util.Optional<String> me = ProcessHandle.current().info().user();
                List<ProcessHandle> left =
                        ProcessHandle.allProcesses()
                                .filter(ph -> me.isPresent() && ph.info().user().equals(me))
                                .filter(
                                        ph ->
                                                ph.info()
                                                        .arguments()
                                                        .map(a -> List.of(a).contains(flag))
                                                        .orElse(false))
                                .collect(java.util.stream.Collectors.toList());
                for (ProcessHandle ph : left) {
                    ph.descendants().forEach(ProcessHandle::destroyForcibly);
                    ph.destroyForcibly();
                }
                for (ProcessHandle ph : left) {
                    try {
                        ph.onExit().get(2, TimeUnit.SECONDS);
                    } catch (Exception e) {
                        // Removed as far as it can be.
                    }
                }
                deleteTree(profile);
                removed++;
                LOGGER.info(
                        "Removed the browser profile {} left by an ended ZAP ({} processes stopped).",
                        profile,
                        left.size());
            }
        } catch (IOException | RuntimeException e) {
            LOGGER.debug("Browser profiles in {} not checked: {}", dir, e.toString());
        }
        return removed;
    }

    /** A directory, not a link, that {@code user} owns and no one else can write to. */
    private static boolean ownPrivateDirectory(Path p, UserPrincipal user) {
        try {
            if (!Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)
                    || !user.equals(Files.getOwner(p, LinkOption.NOFOLLOW_LINKS))) {
                return false;
            }
            PosixFileAttributeView posix =
                    Files.getFileAttributeView(
                            p, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
            if (posix != null) {
                Set<PosixFilePermission> perms = posix.readAttributes().permissions();
                return !perms.contains(PosixFilePermission.GROUP_WRITE)
                        && !perms.contains(PosixFilePermission.OTHERS_WRITE);
            }
            return true;
        } catch (IOException | RuntimeException e) {
            return false;
        }
    }

    private static boolean ownerAlive(String owner) {
        String[] parts = owner.split(" ");
        try {
            long pid = Long.parseLong(parts[0]);
            long started = parts.length > 1 ? Long.parseLong(parts[1]) : 0;
            return ProcessHandle.of(pid)
                    .map(ph -> started == 0 || owner(ph).equals(owner))
                    .orElse(false);
        } catch (NumberFormatException e) {
            // Not written by this code: not ours to remove.
            return true;
        }
    }

    /** For tests: the browser's profile directory. */
    Path profile() {
        return profile;
    }

    /** For tests: the browser's process. */
    ProcessHandle processHandle() {
        return process.toHandle();
    }

    /** Whether the browser runs in its sandbox (false when it had to be started without). */
    boolean isSandboxed() {
        return sandboxed;
    }

    /**
     * Starts the browser and connects to it.
     *
     * @param executable the browser program.
     * @param noSandbox whether to start it without its sandbox (root on Linux needs this).
     * @param timeoutMillis how long the browser may take to start.
     * @throws IOException if it does not start or cannot be reached.
     */
    static CdpBrowser launch(String executable, boolean noSandbox, long timeoutMillis)
            throws IOException {
        ServerSocket proxy = refusingProxy();
        Path profile;
        try {
            profile = Files.createTempDirectory(PROFILE_PREFIX);
            Files.writeString(profile.resolve(OWNER_FILE), owner(ProcessHandle.current()));
        } catch (IOException | RuntimeException e) {
            closeQuietly(proxy);
            throw e;
        }
        // A ZAP that was killed (no shutdown hook runs then) left its browser and profile: they
        // go now. Only profiles of the user who owns the one just made.
        try {
            sweepStale(profile.getParent(), Files.getOwner(profile, LinkOption.NOFOLLOW_LINKS));
        } catch (IOException | RuntimeException e) {
            LOGGER.debug("Browser profiles left by an ended ZAP not checked: {}", e.toString());
        }
        List<String> cmd = new ArrayList<>();
        Path shell = watcherShell();
        if (shell != null) {
            cmd.add(shell.toString());
            cmd.add("-c");
            cmd.add(WATCHER);
            cmd.add("wirezap-browser");
            cmd.add(profile.toAbsolutePath().toString());
        }
        cmd.add(executable);
        cmd.add("--headless=new");
        cmd.add("--remote-debugging-port=0");
        cmd.add("--remote-debugging-address=127.0.0.1");
        cmd.add("--user-data-dir=" + profile.toAbsolutePath());
        // Every connection goes to a proxy that closes it, loopback included ("<-loopback>"
        // removes the implicit bypass): requests the source does not answer fail here.
        cmd.add("--proxy-server=127.0.0.1:" + proxy.getLocalPort());
        cmd.add("--proxy-bypass-list=<-loopback>");
        cmd.add("--no-first-run");
        cmd.add("--no-default-browser-check");
        cmd.add("--disable-background-networking");
        cmd.add("--disable-component-update");
        cmd.add("--disable-sync");
        cmd.add("--disable-extensions");
        cmd.add("--disable-default-apps");
        cmd.add("--disable-domain-reliability");
        cmd.add("--disable-client-side-phishing-detection");
        cmd.add("--disable-breakpad");
        cmd.add("--no-pings");
        cmd.add("--mute-audio");
        cmd.add("--disable-gpu");
        cmd.add("--dns-prefetch-disable");
        if (webRtcPolicy) {
            cmd.add(WEBRTC_POLICY);
        }
        cmd.add(
                "--disable-features=Translate,OptimizationHints,MediaRouter,AutofillServerCommunication");
        cmd.add("--window-size=1280,1024");
        if (noSandbox) {
            cmd.add("--no-sandbox");
        }
        cmd.add("about:blank");
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.redirectOutput(ProcessBuilder.Redirect.DISCARD);
        pb.redirectInput(ProcessBuilder.Redirect.PIPE);
        Process process;
        try {
            process = pb.start();
        } catch (IOException e) {
            closeQuietly(proxy);
            deleteTree(profile);
            throw new IOException("browser could not start: " + e.getMessage(), e);
        }
        Deque<String> tail = new ArrayDeque<>();
        CompletableFuture<String> wsUrl = new CompletableFuture<>();
        Thread reader =
                new Thread(
                        () -> {
                            try (BufferedReader r =
                                    new BufferedReader(
                                            new InputStreamReader(
                                                    process.getErrorStream(),
                                                    StandardCharsets.UTF_8))) {
                                String line;
                                while ((line = r.readLine()) != null) {
                                    Matcher m = DEVTOOLS_LINE.matcher(line);
                                    if (m.find()) {
                                        wsUrl.complete(m.group(1));
                                    }
                                    synchronized (tail) {
                                        tail.addLast(
                                                line.length() > 300
                                                        ? line.substring(0, 300)
                                                        : line);
                                        while (tail.size() > 12) {
                                            tail.removeFirst();
                                        }
                                    }
                                }
                            } catch (IOException e) {
                                // The browser ended.
                            }
                            wsUrl.complete(null);
                        },
                        "ZAP-AdaptiveSpider-browser-stderr");
        reader.setDaemon(true);
        reader.start();
        CdpBrowser browser = new CdpBrowser(process, profile, proxy, tail, !noSandbox);
        String url;
        try {
            url = wsUrl.get(timeoutMillis, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            browser.close();
            throw new IOException("interrupted while the browser started");
        } catch (ExecutionException | TimeoutException e) {
            browser.close();
            throw new IOException(
                    "browser did not start within " + timeoutMillis + " ms" + browser.tail());
        }
        if (url == null) {
            String tailText = browser.tail();
            browser.close();
            throw new IOException("browser exited before it could be reached" + tailText);
        }
        try {
            browser.connect(url, timeoutMillis);
        } catch (IOException e) {
            browser.close();
            throw e;
        }
        return browser;
    }

    /** The last lines the browser wrote, for an error message. */
    String tail() {
        synchronized (stderrTail) {
            if (stderrTail.isEmpty()) {
                return "";
            }
            return ": " + String.join(" | ", stderrTail);
        }
    }

    private static ServerSocket refusingProxy() throws IOException {
        ServerSocket server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        Thread t =
                new Thread(
                        () -> {
                            while (!server.isClosed()) {
                                try {
                                    Socket s = server.accept();
                                    // Closed at once: nothing is relayed.
                                    s.close();
                                } catch (IOException e) {
                                    // Closed, or a connection that went away.
                                }
                            }
                        },
                        "ZAP-AdaptiveSpider-browser-noproxy");
        t.setDaemon(true);
        t.start();
        return server;
    }

    private void connect(String url, long timeoutMillis) throws IOException {
        HttpClient client =
                HttpClient.newBuilder()
                        .proxy(HttpClient.Builder.NO_PROXY)
                        .connectTimeout(Duration.ofMillis(timeoutMillis))
                        .build();
        try {
            socket =
                    client.newWebSocketBuilder()
                            .connectTimeout(Duration.ofMillis(timeoutMillis))
                            .buildAsync(URI.create(url), new Listener())
                            .get(timeoutMillis, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted while connecting to the browser");
        } catch (ExecutionException | TimeoutException | RuntimeException e) {
            throw new IOException("browser not reachable: " + e.getMessage());
        }
    }

    private final class Listener implements WebSocket.Listener {
        private final StringBuilder part = new StringBuilder();
        private boolean dropping;

        @Override
        public void onOpen(WebSocket ws) {
            ws.request(1);
        }

        @Override
        public CompletionStage<?> onText(WebSocket ws, CharSequence data, boolean last) {
            if (!dropping) {
                if (part.length() + data.length() > MAX_MESSAGE_CHARS) {
                    LOGGER.debug("Browser message over {} characters dropped", MAX_MESSAGE_CHARS);
                    part.setLength(0);
                    dropping = true;
                } else {
                    part.append(data);
                }
            }
            if (last) {
                if (!dropping) {
                    inbox.add(part.toString());
                }
                part.setLength(0);
                dropping = false;
            }
            ws.request(1);
            return null;
        }

        @Override
        public CompletionStage<?> onClose(WebSocket ws, int statusCode, String reason) {
            inbox.add(CLOSED);
            return null;
        }

        @Override
        public void onError(WebSocket ws, Throwable error) {
            inbox.add(CLOSED);
        }
    }

    void setHandler(EventHandler handler) {
        this.handler = handler == null ? (m, p, s) -> {} : handler;
    }

    /**
     * Sends a command and waits for its answer, handling the events that arrive meanwhile.
     *
     * @param sessionId the target session, or {@code null} for the browser.
     * @return the command's result.
     */
    Map<String, Object> call(
            String method, Map<String, Object> params, String sessionId, long timeoutMillis)
            throws IOException {
        if (closed) {
            throw new ClosedException("browser closed");
        }
        long id = ++nextId;
        Map<String, Object> msg = new LinkedHashMap<>();
        msg.put("id", id);
        msg.put("method", method);
        msg.put("params", params == null ? Map.of() : params);
        if (sessionId != null) {
            msg.put("sessionId", sessionId);
        }
        waiting.add(id);
        try {
            send(Json.write(msg), timeoutMillis);
            long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis);
            while (true) {
                Map<String, Object> in = answers.remove(id);
                if (in == null) {
                    long left = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
                    if (left <= 0) {
                        throw new NoAnswerException(
                                method + " got no answer in " + timeoutMillis + " ms");
                    }
                    in = receive(left);
                    if (in == null) {
                        continue;
                    }
                    if (in.get("id") == null) {
                        dispatch(in);
                        continue;
                    }
                    long inId = Json.number(in.get("id"), -1);
                    if (inId != id) {
                        // An outer command's answer, kept for it (or one that timed out).
                        keep(inId, in);
                        continue;
                    }
                }
                Object error = in.get("error");
                if (error != null) {
                    throw new ProtocolException(
                            method + ": " + Json.string(Json.object(error).get("message")));
                }
                return Json.object(in.get("result"));
            }
        } finally {
            waiting.remove(id);
            answers.remove(id);
        }
    }

    private void keep(long id, Map<String, Object> answer) {
        if (waiting.contains(id)) {
            answers.put(id, answer);
        }
    }

    /** Handles the events that arrive for the given time. */
    void pump(long millis) throws IOException {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(Math.max(0, millis));
        while (true) {
            while (!deferred.isEmpty() && nesting == 0) {
                dispatchNow(deferred.removeFirst());
            }
            long left = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
            if (left <= 0) {
                return;
            }
            Map<String, Object> in = receive(left);
            if (in == null) {
                continue;
            }
            if (in.get("id") == null) {
                dispatch(in);
            } else {
                keep(Json.number(in.get("id"), -1), in);
            }
        }
    }

    private Map<String, Object> receive(long millis) throws IOException {
        String text;
        try {
            text = inbox.poll(Math.max(1, millis), TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ClosedException("interrupted");
        }
        if (text == null) {
            if (!process.isAlive()) {
                closed = true;
                throw new ClosedException("browser exited" + tail());
            }
            return null;
        }
        if (CLOSED.equals(text)) {
            closed = true;
            inbox.add(CLOSED);
            throw new ClosedException("connection to the browser closed" + tail());
        }
        try {
            return Json.object(Json.parse(text));
        } catch (IllegalArgumentException e) {
            LOGGER.debug("Unreadable browser message: {}", e.getMessage());
            return null;
        }
    }

    private void dispatch(Map<String, Object> event) throws IOException {
        if (nesting >= MAX_NESTING) {
            deferred.addLast(event);
            return;
        }
        dispatchNow(event);
    }

    private void dispatchNow(Map<String, Object> event) throws IOException {
        String method = Json.string(event.get("method"));
        if (method == null) {
            return;
        }
        nesting++;
        try {
            handler.onEvent(
                    method, Json.object(event.get("params")), Json.string(event.get("sessionId")));
        } finally {
            nesting--;
        }
    }

    private void send(String text, long timeoutMillis) throws IOException {
        try {
            socket.sendText(text, true).get(timeoutMillis, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ClosedException("interrupted");
        } catch (ExecutionException | RuntimeException e) {
            closed = true;
            throw new ClosedException("connection to the browser failed: " + e.getMessage());
        } catch (TimeoutException e) {
            throw new NoAnswerException("browser took no command in " + timeoutMillis + " ms");
        }
    }

    boolean isClosed() {
        return closed || !process.isAlive();
    }

    @Override
    public void close() {
        if (socket != null && !closed && process.isAlive()) {
            try {
                Map<String, Object> msg = new LinkedHashMap<>();
                msg.put("id", ++nextId);
                msg.put("method", "Browser.close");
                msg.put("params", Map.of());
                socket.sendText(Json.write(msg), true).get(2, TimeUnit.SECONDS);
            } catch (Exception e) {
                // Stopped below.
            }
        }
        closed = true;
        if (socket != null) {
            socket.abort();
        }
        try {
            if (!process.waitFor(3, TimeUnit.SECONDS)) {
                process.descendants().forEach(ProcessHandle::destroy);
                process.destroy();
                if (!process.waitFor(3, TimeUnit.SECONDS)) {
                    process.descendants().forEach(ProcessHandle::destroyForcibly);
                    process.destroyForcibly();
                    process.waitFor(5, TimeUnit.SECONDS);
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            process.destroyForcibly();
        }
        closeQuietly(refusingProxy);
        deleteTree(profile);
        try {
            Runtime.getRuntime().removeShutdownHook(shutdownHook);
        } catch (IllegalStateException e) {
            // The JVM is ending: the hook runs anyway and finds nothing left to do.
        }
    }

    private static void closeQuietly(ServerSocket s) {
        try {
            s.close();
        } catch (IOException e) {
            // Nothing to do.
        }
    }

    private static void deleteTree(Path dir) {
        for (int attempt = 0; attempt < 3; attempt++) {
            if (!Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) {
                // Removed already (by the shell that ran the browser).
                return;
            }
            try (Stream<Path> walk = Files.walk(dir)) {
                List<Path> paths = new ArrayList<>(walk.toList());
                paths.sort(Comparator.reverseOrder());
                for (Path p : paths) {
                    Files.deleteIfExists(p);
                }
                return;
            } catch (IOException | RuntimeException e) {
                // A file the browser still holds open (Windows): try again shortly.
                try {
                    Thread.sleep(200);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }
        }
        LOGGER.debug("Browser profile {} not fully removed", dir);
    }

    /**
     * Finds a Chromium-based browser: the configured program if given, else Chrome, Chromium or
     * Edge in the usual places and on the PATH.
     *
     * @return the program, or {@code null} if none is found.
     */
    static String find(String configured) {
        if (configured != null && !configured.isBlank()) {
            Path p = Path.of(configured.trim());
            return Files.isRegularFile(p) && Files.isExecutable(p) ? p.toString() : null;
        }
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        List<Path> candidates = new ArrayList<>();
        if (os.contains("win")) {
            for (String env : new String[] {"ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"}) {
                String base = System.getenv(env);
                if (base != null) {
                    candidates.add(Path.of(base, "Google", "Chrome", "Application", "chrome.exe"));
                    candidates.add(Path.of(base, "Chromium", "Application", "chrome.exe"));
                    candidates.add(Path.of(base, "Microsoft", "Edge", "Application", "msedge.exe"));
                }
            }
        } else {
            for (String name :
                    new String[] {
                        "google-chrome",
                        "google-chrome-stable",
                        "chromium",
                        "chromium-browser",
                        "chrome",
                        "microsoft-edge",
                        "microsoft-edge-stable"
                    }) {
                String path = System.getenv("PATH");
                if (path != null) {
                    for (String dir : path.split(java.io.File.pathSeparator)) {
                        if (!dir.isEmpty()) {
                            candidates.add(Path.of(dir, name));
                        }
                    }
                }
            }
            candidates.add(Path.of("/opt/google/chrome/chrome"));
        }
        for (Path p : candidates) {
            if (Files.isRegularFile(p) && Files.isExecutable(p)) {
                return p.toString();
            }
        }
        return null;
    }
}
