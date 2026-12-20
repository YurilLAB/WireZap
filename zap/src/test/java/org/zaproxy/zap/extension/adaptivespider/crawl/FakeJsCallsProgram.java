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
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A stand-in for {@code wirezap-js-calls serve}, in Java so that it runs wherever the tests do.
 *
 * <p>Arguments: the mode, a file with the analysis to answer (with {@code %ID%} for the request's
 * id), and a file each request line is appended to. Modes: {@code answer}, {@code silent} (reads
 * and never answers), {@code exit} (stops at once), {@code garbage} (answers what is not JSON),
 * {@code deaf} (never reads what it is sent), {@code flood} (answers with a line that never ends),
 * {@code partial} (writes half an answer and stops), {@code once} (answers the first request and
 * stops at the second).
 */
public final class FakeJsCallsProgram {

    private static final Pattern ID = Pattern.compile("\"id\":(\\d+)");

    private FakeJsCallsProgram() {}

    public static void main(String[] args) throws Exception {
        String mode = args[0];
        if ("exit".equals(mode)) {
            return;
        }
        if ("deaf".equals(mode)) {
            Thread.sleep(Long.MAX_VALUE);
        }
        String answer = Files.readString(Path.of(args[1]));
        Path log = Path.of(args[2]);
        BufferedReader in =
                new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        String line;
        int answered = 0;
        while ((line = in.readLine()) != null) {
            Files.writeString(
                    log, line + "\n", StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            Matcher m = ID.matcher(line);
            String id = m.find() ? m.group(1) : "0";
            switch (mode) {
                case "silent":
                    break;
                case "garbage":
                    System.out.println("this is not json");
                    System.out.flush();
                    break;
                case "flood":
                    byte[] chunk = "x".repeat(64 * 1024).getBytes(StandardCharsets.US_ASCII);
                    while (true) {
                        System.out.write(chunk);
                        if (System.out.checkError()) {
                            return;
                        }
                    }
                case "partial":
                    String reply = answer.replace("%ID%", id);
                    System.out.print(reply.substring(0, reply.length() / 2));
                    System.out.flush();
                    return;
                case "once":
                    if (answered++ > 0) {
                        return;
                    }
                    System.out.println(answer.replace("%ID%", id));
                    System.out.flush();
                    break;
                default:
                    System.out.println(answer.replace("%ID%", id));
                    System.out.flush();
            }
        }
    }
}
