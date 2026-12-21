/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2022 The ZAP Development Team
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
package org.zaproxy.zap.tasks.internal;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.Reader;
import java.io.Writer;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.apache.commons.configuration.ConfigurationException;
import org.apache.commons.configuration.XMLConfiguration;

public final class Utils {

    private static final String ADD_ON_ELEMENT = "addon";
    private static final String ADD_ON_NODE_PREFIX = "addon_";
    private static final Pattern SHA_256 =
            Pattern.compile("SHA-256:[0-9a-f]{64}", Pattern.CASE_INSENSITIVE);
    private static final Pattern ARTIFACT_NAME =
            Pattern.compile("[a-zA-Z0-9][a-zA-Z0-9._+-]*\\.zap");

    private Utils() {}

    public static Map<String, MarketplaceAddOn> getZapVersionsAddOns(Path zapVersionsFile)
            throws IOException {
        XMLConfiguration zapVersionsXml = new ZapXmlConfiguration();
        try {
            zapVersionsXml.load(zapVersionsFile.toFile());
        } catch (ConfigurationException e) {
            throw new IOException(e);
        }

        Map<String, MarketplaceAddOn> addOns = new HashMap<>();
        for (String id : zapVersionsXml.getStringArray(ADD_ON_ELEMENT)) {
            String key = ADD_ON_NODE_PREFIX + id;
            if (!id.matches("[a-zA-Z0-9_]+")
                    || addOns.containsKey(id)
                    || zapVersionsXml.getList(key + ".url").size() != 1
                    || zapVersionsXml.getList(key + ".hash").size() != 1) {
                throw new IOException("Missing or ambiguous Marketplace entry for " + id);
            }
            addOns.put(
                    id,
                    new MarketplaceAddOn(
                            id,
                            zapVersionsXml.getString(key + ".url"),
                            zapVersionsXml.getString(key + ".hash")));
        }

        return addOns;
    }

    public static MainAddOnsData parseData(Path file) throws IOException {
        try (Reader reader = Files.newBufferedReader(file)) {
            return new ObjectMapper(new YAMLFactory())
                    .enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION)
                    .readValue(reader, MainAddOnsData.class);
        }
    }

    public static MainAddOnsData readLockedAddOns(Path file) throws IOException {
        MainAddOnsData data = parseData(file);
        validateLockedAddOns(data);
        return data;
    }

    public static void validateLockedAddOns(MainAddOnsData data) throws IOException {
        if (data == null || data.getAddOns() == null || data.getAddOns().isEmpty()) {
            throw new IOException("The pinned add-on manifest must contain at least one add-on.");
        }
        Set<String> ids = new HashSet<>();
        for (MainAddOn addOn : data.getAddOns()) {
            if (addOn == null || addOn.getId() == null || addOn.getId().isBlank()) {
                throw new IOException("The pinned add-on manifest contains a missing ID.");
            }
            if (!ids.add(addOn.getId().toLowerCase(Locale.ROOT))) {
                throw new IOException("Duplicate pinned add-on ID: " + addOn.getId());
            }
            artifactFileName(addOn);
            if (addOn.getHash() == null || !SHA_256.matcher(addOn.getHash()).matches()) {
                throw new IOException(
                        "A valid SHA-256 pin is required for add-on " + addOn.getId());
            }
        }
    }

    public static String artifactFileName(MainAddOn addOn) throws IOException {
        if (addOn.getUrl() == null) {
            throw new IOException("Missing artifact URL for add-on " + addOn.getId());
        }
        URI uri;
        try {
            uri = URI.create(addOn.getUrl());
        } catch (IllegalArgumentException e) {
            throw new IOException("Invalid artifact URL for add-on " + addOn.getId(), e);
        }
        if (!"https".equalsIgnoreCase(uri.getScheme())
                || uri.getHost() == null
                || uri.getUserInfo() != null
                || uri.getRawQuery() != null
                || uri.getRawFragment() != null) {
            throw new IOException(
                    "Expected a fixed HTTPS artifact URL for add-on " + addOn.getId());
        }
        String path = uri.getRawPath();
        String name = path.substring(path.lastIndexOf('/') + 1);
        int idEnd = name.indexOf('-');
        if (!ARTIFACT_NAME.matcher(name).matches()
                || idEnd < 1
                || !name.substring(0, idEnd).equals(addOn.getId())) {
            throw new IOException("Invalid artifact filename for add-on " + addOn.getId());
        }
        return name;
    }

    public static String hash(Path file, MainAddOn addOn) throws IOException {
        String existingHash = addOn.getHash();
        String algorithm = existingHash.substring(0, existingHash.indexOf(':'));
        return algorithm + ":" + digest(file, algorithm);
    }

    public static String digest(Path file, String algorithm) throws IOException {
        try (InputStream is = new BufferedInputStream(Files.newInputStream(file))) {
            MessageDigest diggest = MessageDigest.getInstance(algorithm);

            int read = 0;
            byte[] buffer = new byte[4096];
            while ((read = is.read(buffer)) != -1) {
                diggest.update(buffer, 0, read);
            }

            StringBuilder sb = new StringBuilder();
            for (byte b : diggest.digest()) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IOException(e);
        }
    }

    public static void updateYaml(Object data, Path from, Path to) throws IOException {
        String header = new String(Files.readAllBytes(from), StandardCharsets.UTF_8);
        header = header.substring(0, header.indexOf("---"));
        try (Writer writer = Files.newBufferedWriter(to, StandardCharsets.UTF_8)) {
            writer.write(header);
            new ObjectMapper(new YAMLFactory()).writer().writeValue(writer, data);
        }
    }
}
