package org.zaproxy.zap

import org.zaproxy.zap.tasks.internal.Utils

plugins {
    `java-library`
}

val fixtureExe = if (System.getProperty("os.name").startsWith("Windows")) ".exe" else ""
val fixture = rootProject.file("rust/target/debug/wirezap-js-calls-fixture$fixtureExe")
// The Adaptive Spider reads scripts with wirezap-js-calls extract: every test that crawls runs it.
val jsReader = rootProject.file("rust/target/debug/wirezap-js-calls$fixtureExe")
val buildRustTestPrograms by tasks.registering(Exec::class) {
    workingDir(rootProject.file("rust"))
    commandLine(
        "cargo", "build", "--locked", "-p", "wirezap-js-calls", "-p", "wirezap-js-calls-fixture",
        "--target-dir", "target",
    )
    // Tests that never crawl also run where Rust is not installed: without cargo, or when the
    // build fails, the tests that crawl record that scripts were not read, and fail.
    val cargo = if (fixtureExe.isEmpty()) "cargo" else "cargo.exe"
    onlyIf("cargo is installed") {
        System.getenv("PATH").orEmpty().split(File.pathSeparator).any { File(it, cargo).canExecute() }
    }
    isIgnoreExitValue = true
    doLast {
        val code = executionResult.get().exitValue
        if (code != 0) {
            logger.warn("cargo build failed ($code): the tests that crawl cannot read scripts.")
        }
    }
}

tasks.test {
    inputs.files(fixture)
    systemProperty("wirezap.test.jsCallsFixture", fixture.absolutePath)
}

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
    dependsOn(buildRustTestPrograms)
    inputs.files(jsReader)
    systemProperty("wirezap.jsExtract", jsReader.absolutePath)
    // The Rust analyser of scripts (rust/js-calls), when it has been built: the tests that run it
    // for real use it, the others skip. -Pwirezap.jsCalls=PATH names another build.
    val exe = if (System.getProperty("os.name").lowercase().contains("win")) ".exe" else ""
    val jsCalls = providers.gradleProperty("wirezap.jsCalls").orNull
        ?: listOf("release", "debug")
            .map { rootProject.file("rust/target/$it/wirezap-js-calls$exe") }
            .firstOrNull { it.canExecute() }
            ?.absolutePath
    if (jsCalls != null) {
        inputs.file(jsCalls)
        systemProperty("wirezap.test.jsCalls", jsCalls)
    }
}

tasks.register("testAll") {
    group = LifecycleBasePlugin.VERIFICATION_GROUP
    description = "Runs all tests."

    dependsOn(tasks.withType<Test>())
}

val java: JavaPluginExtension
    get() = the<JavaPluginExtension>()

tasks.register<Exec>("benchmarkHistory") {
    group = LifecycleBasePlugin.VERIFICATION_GROUP
    description = "Checks desktop History table edits and measures their cost."
    dependsOn(tasks.testClasses)
    workingDir(rootProject.file("rust"))
    val classpath = java.sourceSets.named("test").map { it.runtimeClasspath }
    doFirst {
        environment("WIREZAP_HISTORY_CLASSPATH", classpath.get().asPath)
    }
    commandLine("cargo", "run", "--quiet", "--locked", "-p", "wirezap-history-benchmark")
}

fun setupTest(name: String, addToCheck: Boolean = true): TaskProvider<Test> {
    val nameTest = "test$name"

    java.sourceSets {
        register(nameTest) {
            compileClasspath += sourceSets["main"].output
            runtimeClasspath += sourceSets["main"].output
        }
    }

    configurations {
        "${nameTest}Implementation" { extendsFrom(configurations["testImplementation"]) }
        "${nameTest}RuntimeOnly" { extendsFrom(configurations["testRuntimeOnly"]) }
    }

    val nameLowerCase = name.lowercase()
    val testTask = tasks.register<Test>(nameTest) {
        group = LifecycleBasePlugin.VERIFICATION_GROUP
        description = "Runs the $nameLowerCase tests."

        testClassesDirs = java.sourceSets[nameTest].output.classesDirs
        classpath = java.sourceSets[nameTest].runtimeClasspath
        shouldRunAfter(tasks.test)

        reports {
            html.outputLocation.set(file("${html.outputLocation.get().asFile.parent}/$nameLowerCase"))
            junitXml.outputLocation.set(file("${junitXml.outputLocation.get().asFile.parent}/$nameLowerCase"))
        }
    }

    if (addToCheck) {
        tasks.check {
            dependsOn(testTask)
        }
    }
    return testTask
}

setupTest("Gui", false)

// Jazzer fuzz tests (src/testFuzz). In a build they replay their seeds and every input that once
// failed, so they run with check; with JAZZER_FUZZ=1 the one fuzz test named with --tests is fuzzed.
setupTest("Fuzz").configure {
    description = "Replays the Jazzer fuzz tests' inputs, or fuzzes one test with JAZZER_FUZZ=1."
    // Jazzer attaches its agent to the running JVM.
    jvmArgs("-XX:+EnableDynamicAgentLoading", "-Xss8m")
    // One input that runs this long hangs. Jazzer gives the JUnit timeout to libFuzzer for each
    // input; while fuzzing, JUnit must not apply it to the whole run as well.
    systemProperty("junit.jupiter.execution.timeout.testtemplate.method.default", "10s")
    if (!System.getenv("JAZZER_FUZZ").isNullOrEmpty()) {
        systemProperty("junit.jupiter.execution.timeout.mode", "disabled")
    }
    // The spider compiles a page's own pattern attribute on purpose, guarded by length and
    // repetition limits; Jazzer's regular expression injection check would report each one.
    systemProperty("jazzer.disabled_hooks", "com.code_intelligence.jazzer.sanitizers.RegexInjection")
    // A fuzzing run lasts as long as asked, and its findings must be seen, not cached away.
    outputs.upToDateWhen { System.getenv("JAZZER_FUZZ").isNullOrEmpty() }
    environment("JAZZER_FUZZ", System.getenv("JAZZER_FUZZ") ?: "")
    providers.gradleProperty("jazzer.maxDuration").orNull?.let { systemProperty("jazzer.max_duration", it) }
    providers.gradleProperty("jazzer.instrument").orNull?.let { systemProperty("jazzer.instrument", it) }
    // The time one input may take before it counts as a slow path (FuzzBudget), 2000 ms by default.
    providers.gradleProperty("fuzz.budgetMillis").orNull?.let { systemProperty("wirezap.fuzz.budgetMillis", it) }
}

// Concurrency and lifecycle stress tests (src/testStress): races between stopping and finishing,
// exhausted thread pools, cleanup after errors and deadlocks. Run by the concurrency CI job.
setupTest("Stress", false).configure {
    description = "Runs the concurrency and lifecycle stress tests."
    maxHeapSize = "1g"
    providers.gradleProperty("stress.rounds").orNull?.let { systemProperty("wirezap.stress.rounds", it) }
}

setupTest("AddOnBundle").configure {
    description = "Validates the pinned default and minimal add-on bundles with ZAP's loader."
    dependsOn("prepareBundledAddOns", "prepareRun", "copyCoreAddOns")

    val manifest = file("src/main/main-add-ons.yml")
    val bundleDir = layout.buildDirectory.dir("bundledAddOns")
    val runDir = layout.buildDirectory.dir("run")
    val coreDir = layout.buildDirectory.dir("coreAddOns")
    inputs.file(manifest)
    inputs.dir(bundleDir)
    inputs.dir(runDir)
    inputs.dir(coreDir)

    val useLocalAddOns = providers.gradleProperty("useLocalAddOns")
        .map { it.toBooleanStrict() }
        .orElse(false)
    onlyIf("The pinned bundle is selected; local add-ons use their own tests.") {
        !useLocalAddOns.get()
    }

    doFirst {
        val entries = Utils.parseData(manifest.toPath()).addOns.joinToString("\n") {
            listOf(it.id, it.url.substringAfterLast('/'), it.hash, it.isCore().toString()).joinToString("\t")
        }
        systemProperty("zap.addonBundle.entries", entries)
        systemProperty("zap.addonBundle.dir", bundleDir.get().asFile.absolutePath)
        systemProperty("zap.addonBundle.runDir", runDir.get().asFile.absolutePath)
        systemProperty("zap.addonBundle.coreDir", coreDir.get().asFile.absolutePath)
        systemProperty("zap.addonBundle.zapVersion", project.version.toString())
    }
}
