package org.zaproxy.zap

import java.nio.file.Files
import java.nio.file.Paths
import de.undercouch.gradle.tasks.download.Download
import de.undercouch.gradle.tasks.download.Verify
import org.apache.tools.ant.filters.ReplaceTokens
import org.apache.tools.ant.taskdefs.condition.Os
import org.cyclonedx.gradle.CycloneDxTask
import org.zaproxy.zap.tasks.internal.Utils
import org.zaproxy.zap.tasks.CreateDmg
import org.zaproxy.zap.tasks.DownloadMainAddOns
import org.zaproxy.zap.tasks.GradleBuildWithGitRepos
import org.zaproxy.zap.tasks.UpdateMainAddOns

plugins {
    de.undercouch.download
}

val dailyVersion = provider { "D-${extra["creationDate"]}" }

val distDir = file("src/main/dist/")
val bundledResourcesPath = "src/main/resources/org/zaproxy/zap/resources"

val cyclonedxRuntimeBom by tasks.registering(CycloneDxTask::class) {
    setIncludeConfigs(listOf(JavaPlugin.RUNTIME_CLASSPATH_CONFIGURATION_NAME))
    setDestination(layout.buildDirectory.dir("reports/bom-runtime").get().asFile)
    setOutputFormat("json")
}

val jar by tasks.existing(Jar::class)
val jarWithBom by tasks.registering(Jar::class) {
    destinationDirectory.set(layout.buildDirectory.dir("libs/withBom/"))

    from(jar.map { it.source }) {
        exclude("MANIFEST.MF")
    }
    from(cyclonedxRuntimeBom)
}

tasks.named<CycloneDxTask>("cyclonedxBom") {
    setDestination(layout.buildDirectory.dir("reports/bom-all").get().asFile)
}

val mainAddOnsFile = file("src/main/main-add-ons.yml")

val downloadMainAddOns by tasks.registering(DownloadMainAddOns::class) {
    group = "build"
    description = "Downloads and verifies the pinned add-ons included by default."

    addOnsData.set(mainAddOnsFile)
    outputDir.set(layout.buildDirectory.dir("mainAddOns"))
}

val updateMainAddOns by tasks.registering(UpdateMainAddOns::class) {
    group = "build"
    description = "Updates the main add-ons from a ZapVersions.xml file."

    addOnsData.set(mainAddOnsFile)
    addOnsDataUpdated.set(mainAddOnsFile)
}

val useLocalAddOns = providers.gradleProperty("useLocalAddOns")
    .map { it.toBooleanStrict() }
    .orElse(false)

val bundledAddOnsSource: Any = provider {
    if (useLocalAddOns.get()) {
        file("src/main/dist/plugin")
    } else {
        downloadMainAddOns
    }
}

val validateLocalAddOns by tasks.registering {
    group = LifecycleBasePlugin.VERIFICATION_GROUP
    description = "Checks that explicitly selected local add-ons are available."

    onlyIf { useLocalAddOns.get() }

    doLast {
        val pluginDir = File(distDir, "plugin")
        val hasAddOns = pluginDir.listFiles()?.any {
            it.isFile && it.name.endsWith(".zap")
        } ?: false
        if (!hasAddOns) {
            throw GradleException(
                "No local .zap add-ons found in $pluginDir. " +
                    "Build and copy the mandatory add-ons from zap-extensions first, " +
                    "or omit -PuseLocalAddOns=true to use the verified default add-ons."
            )
        }
    }
}

val prepareBundledAddOns by tasks.registering(Sync::class) {
    group = "build"
    description = "Prepares default add-ons, or local add-ons with -PuseLocalAddOns=true."

    dependsOn(validateLocalAddOns)

    val addOnFiles = files(bundledAddOnsSource).asFileTree.matching {
        include { it.name.endsWith(".zap") }
    }
    inputs.property("useLocalAddOns", useLocalAddOns)
    from(addOnFiles)
    into(layout.buildDirectory.dir("bundledAddOns"))
    duplicatesStrategy = DuplicatesStrategy.FAIL

    doFirst {
        val duplicateIds = addOnFiles.files.groupBy { it.name.substringBefore('-') }
            .filterValues { it.size > 1 }
        if (duplicateIds.isNotEmpty()) {
            throw GradleException(
                "Multiple versions of the same add-on were selected: " +
                    duplicateIds.entries.sortedBy { it.key }.joinToString { (id, files) ->
                        "$id (${files.map { it.name }.sorted().joinToString()})"
                    }
            )
        }
    }
}

val bundledAddOns = prepareBundledAddOns

val prepareRunAddOns by tasks.registering(Sync::class) {
    group = ApplicationPlugin.APPLICATION_GROUP
    description = "Synchronises only the managed add-ons for running from source."

    from(bundledAddOns)
    into(layout.buildDirectory.dir("run/plugin"))
}

val prepareRun by tasks.registering(Copy::class) {
    group = ApplicationPlugin.APPLICATION_GROUP
    description = "Prepares an installation for running from source with the default add-ons."

    dependsOn(prepareRunAddOns)

    from(distDir) {
        exclude("plugin/**")
    }
    into(layout.buildDirectory.dir("run"))
}

fun startScriptTokenMap(zapJar: String) = mapOf("zapJar" to zapJar, "javaVersion" to (extra["zapJavaVersion"] as JavaVersion).majorVersion)

val distFiles by tasks.registering(Sync::class) {
    destinationDir = layout.buildDirectory.dir("distFiles").get().asFile
    from(jarWithBom)
    from(distDir) {
        filesMatching(listOf("zap.bat", "zap.sh")) {
            filter<ReplaceTokens>("tokens" to startScriptTokenMap(jarWithBom.get().archiveFileName.get()))
        }
        exclude("README.weekly")
        exclude("plugin/**")
    }
    from("src/main/resources/resource/zap.ico")
    from(configurations.named("runtimeClasspath")) {
        into("lib")
    }
    from("$bundledResourcesPath/xml") {
        into("xml")
    }
    from(bundledResourcesPath) {
        include("config.xml", "log4j.properties")
        into("xml")
    }
    from(bundledResourcesPath) {
        include("Messages.properties", "vulnerabilities.xml")
        into("lang")
    }
    from(bundledResourcesPath) {
        include("zapdb.script")
        into("db")
    }
    from(bundledResourcesPath) {
        include("ApacheLicense-2.0.txt")
        into("license")
    }
}

tasks.register<Zip>("distCrossplatform") {
    group = "Distribution"
    description = "Bundles the crossplatform distribution."

    archiveFileName.set("ZAP_${project.version}_Crossplatform.zip")
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true

    val topLevelDir = "ZAP_${project.version}"
    from(distFiles) {
        into(topLevelDir)
    }
    from(bundledAddOns) {
        into("$topLevelDir/plugin")
        exclude("Readme.txt")
    }
}

val copyCoreAddOns by tasks.registering {
    inputs.files(mainAddOnsFile)
    inputs.files(bundledAddOns)
    dependsOn(bundledAddOns)

    val outputDir = layout.buildDirectory.dir("coreAddOns")
    outputs.dir(outputDir)

    doLast {
        val coreAddOns = Utils.parseData(mainAddOnsFile.toPath()).addOns.filter { it -> it.isCore() }.map { it -> it.id }

        sync {
            from(bundledAddOns) {
                exclude { details: FileTreeElement ->
                         !details.path.endsWith(".zap") ||
                         details.file.name.split("-")[0] !in coreAddOns
                }
            }
            into(outputDir)
        }
    }
}

tasks.register<Zip>("distCore") {
    group = "Distribution"
    description = "Bundles the core distribution."

    archiveFileName.set("ZAP_${project.version}_Core.zip")
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true

    val topLevelDir = "ZAP_${project.version}"

    from(distFiles) {
        into(topLevelDir)
    }
    from(copyCoreAddOns) {
        into("$topLevelDir/plugin")
        exclude("Readme.txt")
    }
}

fun isOtherPlatformAddOn(name: String) =
    name.endsWith(".zap") && (name.contains("macos") || name.contains("windows"))

val linuxDistributionRoot = "ZAP_${project.version}"
val distLinux by tasks.registering(Tar::class) {
    group = "Distribution"
    description = "Bundles the Linux distribution."

    archiveFileName.set("ZAP_${project.version}_Linux.tar.gz")
    compression = Compression.GZIP
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true

    from(distFiles) {
        into(linuxDistributionRoot)
    }
    from(bundledAddOns) {
        into("$linuxDistributionRoot/plugin")
        exclude("Readme.txt")
        exclude { isOtherPlatformAddOn(it.name) }
    }
}

tasks.register("verifyLinuxPackage") {
    group = LifecycleBasePlugin.VERIFICATION_GROUP
    description = "Checks the Linux archive against the pinned add-on inventory and SHA-256 digests."

    val archiveFile = distLinux.flatMap { it.archiveFile }
    inputs.file(archiveFile)
    inputs.file(mainAddOnsFile)
    inputs.property("useLocalAddOns", useLocalAddOns)

    doLast {
        if (useLocalAddOns.get()) {
            throw GradleException("verifyLinuxPackage requires the pinned bundle. Omit -PuseLocalAddOns=true.")
        }

        val expected = Utils.readLockedAddOns(mainAddOnsFile.toPath()).addOns
            .associateBy { Utils.artifactFileName(it) }
            .filterKeys { !isOtherPlatformAddOn(it) }
            .toMutableMap()
        val pluginPath = "$linuxDistributionRoot/plugin/"
        var verified = 0

        tarTree(archiveFile.get().asFile).visit {
            if (isDirectory || !path.startsWith(pluginPath)) {
                return@visit
            }
            val entryName = path.removePrefix(pluginPath)
            val addOn = expected.remove(entryName)
                ?: throw GradleException("Unexpected or duplicate Linux archive add-on entry: $path")
            if (!Utils.hash(file.toPath(), addOn).equals(addOn.hash, ignoreCase = true)) {
                throw GradleException("Linux archive add-on digest mismatch: $path")
            }
            verified++
        }

        if (expected.isNotEmpty()) {
            throw GradleException("Linux archive is missing pinned add-ons: ${expected.keys.sorted().joinToString()}")
        }
        logger.lifecycle("Verified $verified pinned add-ons in ${archiveFile.get().asFile.name}.")
    }
}

listOf(
    MacArch("", "", "", "x64", "x86_64", "false", "5b92ba9954ca63470e896cb50acd17c94dc95d03208803617d04dc53ea2c845b"),
    MacArch("Arm64", "_aarch64", " (ARM64)", "aarch64", "arm64", "true", "398046289ca1acef2d3800d74c55a31f08b2fee32a17ee7c1c4e4ad7489f8311")
).forEach { it ->

    val volumeName = "ZAP"
    val appName = "$volumeName.app"
    val macOsJreDir = layout.buildDirectory.dir("macOsJre${it.suffix}").get().asFile
    val macOsJreUnpackDir = File(macOsJreDir, "unpacked")
    val macOsJreVersion = "17.0.21.1+2"
    val macOsJreFile = File(macOsJreDir, "jdk$macOsJreVersion-jre.tar.gz")

    val downloadMacOsJre = tasks.register<Download>("downloadMacOsJre${it.suffix}") {
        src("https://api.adoptium.net/v3/binary/version/jdk-$macOsJreVersion/mac/${it.arch}/jre/hotspot/normal/eclipse?project=jdk")
        dest(macOsJreFile)
        connectTimeout(60_000)
        readTimeout(60_000)
        onlyIfModified(true)
        doFirst {
            require(Os.isFamily(Os.FAMILY_MAC)) {
                "To build the macOS distribution the OS must be macOS."
            }
        }
    }

    val verifyMacOsJre = tasks.register<Verify>("verifyMacOsJre${it.suffix}") {
        dependsOn(downloadMacOsJre)
        src(macOsJreFile)
        algorithm("SHA-256")
        checksum(it.checksum)
    }

    val unpackMacOSJre = tasks.register<Copy>("unpackMacOSJre${it.suffix}") {
        dependsOn(verifyMacOsJre)
        from(tarTree(macOsJreFile))
        into(macOsJreUnpackDir)
        doFirst {
            delete(macOsJreUnpackDir)
        }
        doLast {
            // Rename top level dir to start with "jre" to match the
            // expectations of zap.sh script.
            val dirName = macOsJreUnpackDir.listFiles()[0].name
            ant.withGroovyBuilder {
                "move"(mapOf("file" to "$macOsJreUnpackDir/$dirName", "tofile" to "$macOsJreUnpackDir/jre-$dirName"))
            }
        }
    }

    val macOsDistDataDir = layout.buildDirectory.dir("macOsDistData${it.suffix}").get().asFile
    val prepareDistMac = tasks.register<Copy>("prepareDistMac${it.suffix}") {
        destinationDir = macOsDistDataDir
        from(unpackMacOSJre) {
            into("$appName/Contents/PlugIns/")
        }
        from("src/main/macOS/") {
            filesMatching("**/Info.plist") {
                filter<ReplaceTokens>(
                    "tokens" to mapOf(
                        "JREDIR" to macOsJreUnpackDir.listFiles()[0].name,
                        "SHORT_VERSION_STRING" to "$version",
                        "VERSION_STRING" to "2",
                        "ZAPJAR" to jarWithBom.get().archiveFileName.get(),
                        "LS_ARCHITECTURE" to it.lsArchitecture,
                        "LS_REQUIRES_NATIVE_EXECUTION" to it.lsRequiresNativeExecution
                    )
                )
            }
        }
        from("src/main/resources/resource/ZAP.icns") {
            into("$appName/Contents/Resources/")
        }
        val zapDir = "$appName/Contents/Java/"
        from(distFiles) {
            into(zapDir)
            exclude(listOf("zap.bat", "zap.ico"))
        }
        from(bundledAddOns) {
            into("$zapDir/plugin")
            exclude(listOf("Readme.txt", "*linux*.zap", "*windows*.zap"))
        }

        doFirst {
            delete(macOsDistDataDir)
        }
    }

    tasks.register<CreateDmg>("distMac${it.suffix}") {
        group = "Distribution"
        description = "Bundles the macOS${it.taskDesc} distribution."

        dependsOn(prepareDistMac)

        volname.set(volumeName)
        workingDir.set(macOsDistDataDir)
        dmg.set(layout.buildDirectory.file("distributions/${volumeName}_$version${it.fileNameSuffix}.dmg"))

        doFirst {
            val symlink = Paths.get("$macOsDistDataDir/Applications")
            if (Files.notExists(symlink)) {
                Files.createSymbolicLink(symlink, Paths.get("/Applications"))
            }
        }
    }
}

val jarDaily by tasks.registering(Jar::class) {
    archiveVersion.set(dailyVersion)

    from(jarWithBom.map { it.source }) {
        exclude("MANIFEST.MF")
    }
}

val distDaily by tasks.registering(Zip::class) {
    group = "Distribution"
    description = "Bundles the daily distribution."

    archiveFileName.set(dailyVersion.map { "ZAP_$it.zip" })
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true

    val rootDir = "ZAP_${dailyVersion.get()}"
    val startScripts = listOf("zap.bat", "zap.sh")

    from(jarDaily) {
        into(rootDir)
    }
    from(distDir) {
        into(rootDir)
        include(startScripts)
        filesMatching(startScripts) {
            filter<ReplaceTokens>("tokens" to startScriptTokenMap(jarDaily.get().archiveFileName.get()))
        }
    }
    from(bundledAddOns) {
        into("$rootDir/plugin")
    }
    from(distDir) {
        into(rootDir)
        include("README.weekly")
        rename { "README" }
    }
    from(distFiles) {
        into(rootDir)
        exclude(jarWithBom.get().archiveFileName.get())
        exclude("README")
        exclude(startScripts)
    }
}

tasks.named("assemble") {
    dependsOn(distDaily)
}

val weeklyAddOnsDir = layout.buildDirectory.dir("weeklyAddOns")
val buildWeeklyAddOns by tasks.registering(GradleBuildWithGitRepos::class) {
    group = "Distribution"
    description = "Builds the weekly add-ons from source for weekly distribution."

    repositoriesDirectory.set(temporaryDir)
    repositoriesDataFile.set(file("src/main/weekly-add-ons.json"))
    clean.set(true)
    quiet.set(System.getenv("ZAP_WEEKLY_QUIET") != "false")

    tasks {
        if (System.getenv("ZAP_WEEKLY_ADDONS_NO_TEST") != "true") {
            register("test")
        }
        register("copyZapAddOn") {
            args.set(listOf("--into=${weeklyAddOnsDir.get().asFile}"))
        }
    }

    doFirst {
        delete(weeklyAddOnsDir)
        mkdir(weeklyAddOnsDir)
    }
}

val prepareDistWeekly by tasks.registering(Sync::class) {

    dependsOn(buildWeeklyAddOns)

    val startScripts = listOf("zap.bat", "zap.sh")

    from(jarDaily)
    from(distDir) {
        include(startScripts)
        filesMatching(startScripts) {
            filter<ReplaceTokens>("tokens" to startScriptTokenMap(jarDaily.get().archiveFileName.get()))
        }
    }
    from(weeklyAddOnsDir) {
        into("plugin")
    }
    from(distDir) {
        include("README.weekly")
        rename { "README" }
    }
    from(distFiles) {
        exclude(jarWithBom.get().archiveFileName.get())
        exclude("README")
        exclude(startScripts)
    }
    into(layout.buildDirectory.dir("distFilesWeekly"))
}

tasks.register<Zip>("distWeekly") {
    group = "Distribution"
    description = "Bundles the weekly distribution."

    archiveFileName.set(dailyVersion.map { "ZAP_WEEKLY_$it.zip" })
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true

    from(prepareDistWeekly) {
        into("ZAP_${dailyVersion.get()}")
    }
}

data class MacArch(
    val suffix: String,
    val fileNameSuffix: String,
    val taskDesc: String,
    val arch: String,
    val lsArchitecture: String,
    val lsRequiresNativeExecution: String,
    val checksum: String
)
