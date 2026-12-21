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
package org.zaproxy.zap.tasks;

import com.github.zafarkhaja.semver.Version;
import java.io.IOException;
import java.nio.file.Path;
import java.util.Map;
import java.util.regex.Pattern;
import org.gradle.api.DefaultTask;
import org.gradle.api.file.RegularFileProperty;
import org.gradle.api.tasks.InputFile;
import org.gradle.api.tasks.OutputFile;
import org.gradle.api.tasks.TaskAction;
import org.gradle.api.tasks.options.Option;
import org.zaproxy.zap.tasks.internal.MainAddOn;
import org.zaproxy.zap.tasks.internal.MainAddOnsData;
import org.zaproxy.zap.tasks.internal.MarketplaceAddOn;
import org.zaproxy.zap.tasks.internal.Utils;

public abstract class UpdateMainAddOns extends DefaultTask {

    // Only the numeric version can change automatically. A publisher, tag format,
    // maturity or file name change needs a review of the new source.
    private static final Pattern RELEASE =
            Pattern.compile(
                    "(https://github\\.com/[a-zA-Z0-9-]+/[a-zA-Z0-9-]+/releases/download/[a-zA-Z0-9-]*v)"
                            + "([0-9]+(?:\\.[0-9]+\\.[0-9]+)?)/([a-zA-Z0-9_]+-(?:alpha|beta|release)-)\\2\\.zap");

    @InputFile
    public abstract RegularFileProperty getZapVersions();

    @Option(
            option = "zap-versions",
            description = "The file system path to a ZapVersions.xml file.")
    public void setZapVersionsPath(String path) {
        getZapVersions().set(getProject().getParent().file(path));
    }

    @InputFile
    public abstract RegularFileProperty getAddOnsData();

    @OutputFile
    public abstract RegularFileProperty getAddOnsDataUpdated();

    @TaskAction
    public void update() throws IOException {
        Path zapVersions = getZapVersions().getAsFile().get().toPath();
        Map<String, MarketplaceAddOn> marketplace = Utils.getZapVersionsAddOns(zapVersions);
        MainAddOnsData data = Utils.readLockedAddOns(getAddOnsData().get().getAsFile().toPath());
        updateAddOns(data, marketplace);
        Utils.validateLockedAddOns(data);

        Utils.updateYaml(
                data,
                getAddOnsData().get().getAsFile().toPath(),
                getAddOnsDataUpdated().get().getAsFile().toPath());
    }

    private void updateAddOns(MainAddOnsData data, Map<String, MarketplaceAddOn> marketplace)
            throws IOException {
        for (MainAddOn mainAddOn : data.getAddOns()) {
            MarketplaceAddOn marketplaceAddOn = marketplace.get(mainAddOn.getId());
            if (marketplaceAddOn == null) {
                throw new IOException(
                        "Add-on with ID " + mainAddOn.getId() + " not found in marketplace.");
            }

            if (mainAddOn.getUrl().equals(marketplaceAddOn.getUrl())) {
                if (!mainAddOn.getHash().equalsIgnoreCase(marketplaceAddOn.getHash())) {
                    throw new IOException("Checksum changed at the same URL for " + mainAddOn.getId());
                }
                continue;
            }
            var previous = RELEASE.matcher(mainAddOn.getUrl());
            var next = RELEASE.matcher(marketplaceAddOn.getUrl());
            if (previous.matches() && mainAddOn.getSkippedVersions().contains(previous.group(2))) {
                throw new IOException(
                        "The pinned version of " + mainAddOn.getId() + " is listed as skipped");
            }
            if (next.matches() && mainAddOn.getSkippedVersions().contains(next.group(2))) {
                getLogger()
                        .lifecycle(
                                "{}: {} is skipped, the pin stays at {}",
                                mainAddOn.getId(),
                                next.group(2),
                                previous.matches() ? previous.group(2) : mainAddOn.getUrl());
                continue;
            }
            if (!previous.matches()
                    || !next.matches()
                    || !previous.group(1).equals(next.group(1))
                    || !previous.group(3).equals(next.group(3))
                    || version(previous.group(2)).compareTo(version(next.group(2))) >= 0) {
                throw new IOException(
                        "Review a source, channel or non-increasing version change for "
                                + mainAddOn.getId());
            }
            getLogger().lifecycle(
                    "{}: {} -> {}", mainAddOn.getId(), previous.group(2), next.group(2));
            mainAddOn.setUrl(marketplaceAddOn.getUrl());
            mainAddOn.setHash(marketplaceAddOn.getHash());
        }
    }

    private static Version version(String value) {
        return Version.valueOf(value.contains(".") ? value : value + ".0.0");
    }
}
