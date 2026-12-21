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
package org.zaproxy.zap.control;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import java.util.zip.ZipFile;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

/** Checks the real downloaded artifacts and generated installation, without loading their code. */
class AddOnBundleTest {

    private static Map<String, ExpectedAddOn> expected;
    private static List<AddOn> addOns;
    private static List<AddOn> coreAddOns;
    private static Path bundleDir;
    private static Path runDir;
    private static Path coreDir;

    @BeforeAll
    static void readBundles() throws IOException {
        bundleDir = Path.of(requiredProperty("dir"));
        runDir = Path.of(requiredProperty("runDir"));
        coreDir = Path.of(requiredProperty("coreDir"));
        expected = new LinkedHashMap<>();
        for (String entry : requiredProperty("entries").split("\n")) {
            String[] fields = entry.split("\t", -1);
            assertEquals(4, fields.length, "Invalid bundle manifest entry: " + entry);
            ExpectedAddOn addOn =
                    new ExpectedAddOn(
                            fields[0], fields[1], fields[2], Boolean.parseBoolean(fields[3]));
            assertFalse(expected.containsKey(addOn.id()), "Duplicate add-on ID: " + addOn.id());
            expected.put(addOn.id(), addOn);
        }
        assertFalse(expected.isEmpty(), "The default add-on bundle must not be empty.");
        addOns = readAddOns(bundleDir);
        coreAddOns = readAddOns(coreDir);
    }

    @Test
    void shouldIncludeTheRequiredForkCapabilities() {
        Set<String> capabilities =
                Set.of(
                        "accessControl",
                        "alertFilters",
                        "ascanrules",
                        "ascanrulesBeta",
                        "authhelper",
                        "automation",
                        "client",
                        "commonlib",
                        "custompayloads",
                        "database",
                        "encoder",
                        "exim",
                        "formhandler",
                        "fuzz",
                        "graaljs",
                        "graphql",
                        "help",
                        "httpsInfo",
                        "insights",
                        "network",
                        "oast",
                        "openapi",
                        "params",
                        "postman",
                        "pscan",
                        "pscanrules",
                        "pscanrulesBeta",
                        "ptk",
                        "quickstart",
                        "replacer",
                        "reports",
                        "requester",
                        "retest",
                        "retire",
                        "scripts",
                        "selenium",
                        "sequence",
                        "soap",
                        "spider",
                        "webdriverlinux",
                        "webdriverwindows",
                        "websocket",
                        "zest");
        assertEquals(
                List.of(),
                capabilities.stream().filter(id -> !expected.containsKey(id)).sorted().toList(),
                "Missing default capabilities");
        assertFalse(expected.containsKey("spiderAjax"), "Use the Client Spider in default builds.");
        assertFalse(
                expected.containsKey("domxss"),
                "Use the current browser analysis in default builds.");
    }

    @Test
    void shouldPrepareExactlyThePinnedFiles() throws IOException {
        Set<String> names =
                expected.values().stream().map(ExpectedAddOn::fileName).collect(Collectors.toSet());
        assertEquals(
                expected.size(), names.size(), "Duplicate artifact file names in the manifest.");
        assertEquals(names, directoryEntryNames(bundleDir));
        assertEquals(names, directoryEntryNames(runDir.resolve("plugin")));
        assertEquals(
                expected.keySet(), addOns.stream().map(AddOn::getId).collect(Collectors.toSet()));
        assertEquals(expected.size(), addOns.size(), "Multiple versions of the same add-on.");
        assertTrue(
                Files.isDirectory(runDir.resolve("db")),
                "Missing source installation DB resources.");
        assertTrue(
                Files.isDirectory(runDir.resolve("lang")),
                "Missing source installation translations.");
    }

    @TestFactory
    Stream<DynamicTest> shouldPreserveVerifiedArtifactsInTheSourceInstallation() {
        return expected.values().stream()
                .map(
                        entry ->
                                DynamicTest.dynamicTest(
                                        entry.id(),
                                        () -> {
                                            assertTrue(
                                                    entry.hash().matches("SHA-256:[0-9a-fA-F]{64}"),
                                                    "Default artifacts must pin a SHA-256 digest.");
                                            assertEquals(
                                                    entry.hash().toLowerCase(),
                                                    sha256(bundleDir.resolve(entry.fileName())));
                                            assertEquals(
                                                    entry.hash().toLowerCase(),
                                                    sha256(
                                                            runDir.resolve("plugin")
                                                                    .resolve(entry.fileName())));
                                            AddOn addOn =
                                                    new AddOn(bundleDir.resolve(entry.fileName()));
                                            assertEquals(entry.id(), addOn.getId());
                                            checkPackage(addOn, entry);
                                        }));
    }

    private static void checkPackage(AddOn addOn, ExpectedAddOn entry) throws IOException {
        String version = addOn.getVersion().toString();
        String prefix = entry.id() + "-" + addOn.getStatus() + "-";
        assertTrue(
                entry.fileName().equals(prefix + version + ".zap")
                        || (version.endsWith(".0.0")
                                && entry.fileName()
                                        .equals(
                                                prefix
                                                        + addOn.getVersion().getMajorVersion()
                                                        + ".zap")),
                () ->
                        "Manifest version/status mismatch: "
                                + entry.fileName()
                                + " vs "
                                + prefix
                                + version);

        try (ZipFile zip = new ZipFile(addOn.getFile())) {
            var extensions =
                    Stream.concat(
                                    addOn.getExtensions().stream(),
                                    addOn.getExtensionsWithDeps().stream())
                            .toList();
            if (!Set.of(
                            "directorylistv1",
                            "help",
                            "scanpolicies",
                            "webdriverlinux",
                            "webdriverwindows")
                    .contains(entry.id())) {
                assertFalse(extensions.isEmpty(), "No extension entry point for " + entry.id());
            }
            for (String extension : extensions) {
                String path = extension.replace('.', '/') + ".class";
                assertTrue(zip.getEntry(path) != null && zip.getEntry(path).getSize() > 0, path);
            }
            for (String file : addOn.getFiles()) {
                assertNotNull(zip.getEntry(file), "Missing declared resource " + file);
            }
            if (entry.id().startsWith("webdriver")) {
                boolean windows = entry.id().equals("webdriverwindows");
                for (String driver : List.of("chromedriver", "geckodriver")) {
                    String path =
                            "webdriver/"
                                    + (windows ? "windows" : "linux")
                                    + "/64/"
                                    + driver
                                    + (windows ? ".exe" : "");
                    assertTrue(addOn.getFiles().contains(path), "Missing platform driver " + path);
                    assertTrue(zip.getEntry(path).getSize() > 0, "Empty driver " + path);
                }
            }
        }
    }

    @TestFactory
    Stream<DynamicTest> shouldSatisfyDefaultAddOnRequirements() {
        return requirementTests(addOns);
    }

    @Test
    void shouldPrepareExactlyTheMinimalBundle() throws IOException {
        Set<String> names =
                expected.values().stream()
                        .filter(ExpectedAddOn::core)
                        .map(ExpectedAddOn::fileName)
                        .collect(Collectors.toSet());
        assertFalse(names.isEmpty(), "The minimal bundle must not be empty.");
        assertEquals(names, directoryEntryNames(coreDir));
        assertEquals(names.size(), coreAddOns.size());
    }

    @Test
    void shouldIncludeBundledComponentNotices() throws IOException {
        Path notices = runDir.resolve("third-party-addons");
        assertTrue(Files.isRegularFile(notices.resolve("README.md")));
        assertTrue(Files.isRegularFile(notices.resolve("PTK-AGPL-3.0.txt")));
        String text = Files.readString(notices.resolve("README.md"));
        for (String id :
                List.of(
                        "accessControl",
                        "ascanrulesBeta",
                        "custompayloads",
                        "httpsInfo",
                        "params",
                        "pscanrulesBeta",
                        "ptk")) {
            var entry = expected.get(id);
            String file = entry.fileName();
            String version = file.substring(file.lastIndexOf('-') + 1, file.length() - 4);
            assertTrue(
                    text.contains("(`" + id + "`) | " + version + " |"),
                    "Review notices for " + file);
        }
        var ptk = expected.get("ptk");
        assertTrue(
                text.contains(ptk.fileName()) && text.contains(ptk.hash().substring(8)),
                "Review PTK's source and embedded license before updating its pin.");
    }

    @TestFactory
    Stream<DynamicTest> shouldSatisfyMinimalAddOnRequirements() {
        return requirementTests(coreAddOns);
    }

    private static Stream<DynamicTest> requirementTests(List<AddOn> available) {
        return available.stream()
                .map(
                        addOn ->
                                DynamicTest.dynamicTest(
                                        addOn.getId(),
                                        () -> {
                                            assertTrue(
                                                    addOn.canLoadInVersion(
                                                            requiredProperty("zapVersion")),
                                                    "Incompatible ZAP version for "
                                                            + addOn.getId());
                                            assertTrue(
                                                    addOn.canRunInJavaVersion("17"),
                                                    "Requires Java newer than 17: "
                                                            + addOn.getId());
                                            AddOn.AddOnRunRequirements requirements =
                                                    addOn.calculateInstallRequirements(available);
                                            assertTrue(
                                                    requirements.isRunnable(),
                                                    () ->
                                                            addOn.getId()
                                                                    + ": "
                                                                    + AddOnRunIssuesUtils
                                                                            .getRunningIssues(
                                                                                    requirements));
                                        }));
    }

    private static List<AddOn> readAddOns(Path directory) throws IOException {
        List<AddOn> result = new ArrayList<>();
        try (Stream<Path> files = Files.list(directory)) {
            for (Path file : files.filter(AddOnBundleTest::isAddOnFile).sorted().toList()) {
                result.add(new AddOn(file));
            }
        }
        return result;
    }

    private static Set<String> directoryEntryNames(Path directory) throws IOException {
        try (Stream<Path> files = Files.list(directory)) {
            return files.map(path -> path.getFileName().toString()).collect(Collectors.toSet());
        }
    }

    private static boolean isAddOnFile(Path path) {
        return Files.isRegularFile(path) && path.getFileName().toString().endsWith(".zap");
    }

    private static String sha256(Path file) throws IOException, NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (InputStream input = Files.newInputStream(file)) {
            byte[] buffer = new byte[8192];
            int read;
            while ((read = input.read(buffer)) != -1) {
                digest.update(buffer, 0, read);
            }
        }
        return "sha-256:" + HexFormat.of().formatHex(digest.digest());
    }

    private static String requiredProperty(String name) {
        String value = System.getProperty("zap.addonBundle." + name);
        assertNotNull(value, "Run this test with :zap:testAddOnBundle; missing property " + name);
        return value;
    }

    private record ExpectedAddOn(String id, String fileName, String hash, boolean core) {}
}
