package org.zaproxy.zap

import org.apache.tools.ant.filters.ReplaceTokens
import org.cyclonedx.gradle.CycloneDxTask
import org.zaproxy.zap.tasks.internal.ReproducibleBom
import org.zaproxy.zap.tasks.internal.Utils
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

// The plugin writes a random serial number and the time into every BOM, and the core JAR carries
// its BOM: rewrite both the way the CycloneDX Maven plugin's reproducible mode does, so that two
// builds of the same sources give the same bytes.
val bomCoordinates = provider { "${project.group}:${project.name}:${project.version}" }
tasks.withType<CycloneDxTask>().configureEach {
    val bomDir = destination
    val bomName = outputName
    val coordinates = bomCoordinates
    doLast {
        val dir = bomDir.get()
        val name = bomName.get()
        File(dir, "$name.json").takeIf { it.isFile }?.let {
            ReproducibleBom.json(it.toPath(), coordinates.get())
        }
        File(dir, "$name.xml").takeIf { it.isFile }?.let {
            ReproducibleBom.xml(it.toPath(), coordinates.get())
        }
    }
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

// Use the same locked build for benchmarks, package checks and signed release archives.
val bundleRust = providers.gradleProperty("bundleRust").map { it.toBoolean() }.orElse(false)
val rustWorkspace = rootProject.file("rust")
val rustTool = rustWorkspace.resolve("target/linux-package/release/wirezap-js-calls")
val buildLinuxRust by tasks.registering(Exec::class) {
    workingDir(rustWorkspace)
    commandLine("cargo", "build", "--release", "--locked", "-p", "wirezap-js-calls", "--target-dir", "target/linux-package")
    // Keep paths embedded in Rust diagnostics independent of the checkout and Cargo home.
    val cargoHome = System.getenv("CARGO_HOME") ?: File(System.getProperty("user.home"), ".cargo").absolutePath
    environment("CARGO_ENCODED_RUSTFLAGS", "--remap-path-prefix=$cargoHome=/cargo\u001f--remap-path-prefix=$rustWorkspace=/wirezap/rust")
    doFirst {
        if (System.getProperty("os.name") != "Linux") {
            throw GradleException("Build the Rust-enabled Linux archive on Linux.")
        }
    }
}

val distLinux by tasks.registering(Tar::class) {
    group = "Distribution"
    description = "Bundles the Linux distribution."

    val variant = if (bundleRust.get()) "Linux" else "Linux-no-rust"
    archiveFileName.set("ZAP_${project.version}_$variant.tar.gz")
    compression = Compression.GZIP
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
    // The modes come from the checkout, which follows the umask of whoever cloned it: fix them, so a
    // rebuild by someone else gives the same archive. The launcher and bundled tool are executable.
    dirPermissions {
        unix("0755")
    }
    filePermissions {
        unix("0644")
    }
    filesMatching("**/zap.sh") {
        permissions {
            unix("0755")
        }
    }

    from(distFiles) {
        into(linuxDistributionRoot)
    }
    from(bundledAddOns) {
        into("$linuxDistributionRoot/plugin")
        exclude("Readme.txt")
        exclude { isOtherPlatformAddOn(it.name) }
    }
    if (bundleRust.get()) {
        dependsOn(buildLinuxRust)
        inputs.file(rustTool)
        doFirst {
            if (!rustTool.canExecute()) {
                throw GradleException("Missing executable Linux component: $rustTool")
            }
        }
        from(rustTool) {
            into("$linuxDistributionRoot/tools")
            filePermissions {
                unix("0755")
            }
        }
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
