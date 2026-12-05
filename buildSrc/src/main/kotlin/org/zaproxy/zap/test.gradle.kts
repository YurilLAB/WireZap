package org.zaproxy.zap

import org.zaproxy.zap.tasks.internal.Utils

plugins {
    `java-library`
}

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
}

tasks.register("testAll") {
    group = LifecycleBasePlugin.VERIFICATION_GROUP
    description = "Runs all tests."

    dependsOn(tasks.withType<Test>())
}

val java: JavaPluginExtension
    get() = the<JavaPluginExtension>()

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
