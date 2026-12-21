import japicmp.model.JApiChangeStatus
import me.champeau.gradle.japicmp.JapicmpTask
import net.ltgt.gradle.errorprone.errorprone
import org.zaproxy.gradle.spotless.ValidateImports
import org.zaproxy.zap.japicmp.AcceptMethodAbstractNowDefaultRule
import org.zaproxy.zap.tasks.GradleBuildWithGitRepos
import org.zaproxy.zap.tasks.UpdateLegalNotice
import org.zaproxy.zap.tasks.internal.JapicmpExcludedData
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import java.util.stream.Collectors

plugins {
    `java-library`
    jacoco
    alias(libs.plugins.spotless)
    alias(libs.plugins.japicmp)
    alias(libs.plugins.cyclonedx)
    alias(libs.plugins.zaproxy.common)
    alias(libs.plugins.crowdin)
    alias(libs.plugins.pitest)
    org.zaproxy.zap.distributions
    org.zaproxy.zap.installers
    org.zaproxy.zap.`github-releases`
    org.zaproxy.zap.jflex
    org.zaproxy.zap.publish
    org.zaproxy.zap.spotless
    org.zaproxy.zap.test
}

group = "org.zaproxy"
val versionBC = project.property("zap.japicmp.baseversion") as String

val versionLangFile = "1"
// SOURCE_DATE_EPOCH (https://reproducible-builds.org/specs/source-date-epoch/) fixes the date a build
// writes into the JAR manifest, so a rebuild on another day gives the same bytes.
val creationDate by extra {
    project.findProperty("creationDate")
        ?: System.getenv("SOURCE_DATE_EPOCH")?.takeIf { it.isNotBlank() }?.let {
            Instant.ofEpochSecond(it.trim().toLong()).atZone(ZoneOffset.UTC).toLocalDate().toString()
        }
        ?: LocalDate.now().toString()
}
val distDir = file("src/main/dist/")

fun isZapRelease() = System.getenv("ZAP_RELEASE") != null

val zapJavaVersion by extra { if (isZapRelease()) JavaVersion.toVersion(System.getenv("ZAP_JAVA_VERSION")) else JavaVersion.VERSION_17 }

java {
    // Compile with appropriate Java version when building ZAP releases.
    if (isZapRelease()) {
        toolchain {
            languageVersion.set(JavaLanguageVersion.of(zapJavaVersion.majorVersion))
        }
    } else {
        sourceCompatibility = zapJavaVersion
        targetCompatibility = zapJavaVersion
    }
}

crowdin {
    credentials {
        token.set(System.getenv("CROWDIN_AUTH_TOKEN"))
    }

    configuration {
        file.set(file("gradle/crowdin.yml"))
    }
}

tasks.named<JacocoReport>("jacocoTestReport") {
    reports {
        xml.required.set(true)
    }
}

spotless {
    java {
        bumpThisNumberIfACustomStepChanges(2)
        custom(
            "validateImports",
            ValidateImports(
                mapOf(
                    "import org.apache.commons.lang." to
                        "Import/use classes from Commons Lang 3, instead of Lang 2.",
                    "import org.apache.commons.codec." to
                        "Do not use import org.apache.commons.codec.",
                ),
            ),
        )
    }
}

tasks.withType<JavaCompile>().configureEach {
    options.compilerArgs = options.compilerArgs + "-parameters"
    val javaVersion = if (isZapRelease()) zapJavaVersion else JavaVersion.current()
    if (javaVersion >= JavaVersion.VERSION_21) {
        options.compilerArgs = options.compilerArgs + "-Xlint:-this-escape"
    }
}

dependencies {
    api(libs.rsyntaxtextarea)
    api(libs.javaSemver)
    implementation(libs.commons.beanutils)
    implementation(libs.commons.codec)
    api(libs.commons.collections)
    api(libs.commons.configuration)
    api(libs.commons.httpclient)
    api(libs.commons.io)
    api(libs.commons.lang)
    api(libs.commons.lang3)
    api(libs.commons.text)
    implementation(libs.harlib)
    implementation(libs.pdfbox)
    api(libs.javahelp)
    api(libs.log4j.api)
    api(libs.log4j.api12)
    implementation(libs.log4j.core)
    implementation(libs.log4j.jul)
    api(libs.jerichoHtml)
    api(variantOf(libs.jsonlib) { classifier("jdk15") })
    api(libs.commons.csv)
    api(libs.hsqldb)
    api(libs.jfreechart)
    api(libs.jgraphtcore)
    api(libs.swingx)

    implementation(libs.flatlaf)
    implementation(libs.flatlaf.swingx)

    runtimeOnly(libs.commons.logging)
    runtimeOnly(libs.xom) {
        setTransitive(false)
    }

    // Include annotations used by Log4j2 Core library to avoid compiler warnings.
    compileOnly(libs.bndAnnotation)
    compileOnly(libs.findbugsAnnotations)
    testCompileOnly(libs.bndAnnotation)
    testCompileOnly(libs.findbugsAnnotations)

    testImplementation(libs.bytebuddy)
    testImplementation(libs.assertj.core)
    testImplementation(libs.hamcrest.core)
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platformLauncher)
    testImplementation(libs.mockito)
    testImplementation(libs.log4j.slf4j)

    testRuntimeOnly(files(distDir))

    testGuiImplementation(libs.assertj.swing)

    "testFuzzImplementation"(libs.jazzer.junit)
    // The stress tests drive the crawler against the in-memory sites of the unit tests.
    "testStressImplementation"(sourceSets.test.get().output)
}

sourceSets.named("testFuzz") {
    resources {
        // Jazzer writes what it finds next to the inputs it replays, which it keeps in
        // src/test/resources/<package>/<Class>Inputs/<method>; they are the fuzz tests' resources.
        srcDir("src/test/resources")
        include("**/*FuzzTestInputs/**")
    }
}

// OpenJDK jcstress tests (src/jcstress): small concurrent actors run against the fork's shared state
// millions of times, in forked JVMs, to find interleavings a unit test never meets.
val jcstress by sourceSets.creating {
    compileClasspath += sourceSets.main.get().output
    runtimeClasspath += sourceSets.main.get().output
}

configurations {
    "jcstressImplementation" { extendsFrom(configurations.implementation.get()) }
    "jcstressRuntimeOnly" { extendsFrom(configurations.runtimeOnly.get()) }
}

dependencies {
    "jcstressImplementation"(libs.jcstress.core)
    "jcstressAnnotationProcessor"(libs.jcstress.core)
}

tasks.named<JavaCompile>("compileJcstressJava") {
    // jcstress generates a harness for each test, which Error Prone would check as well.
    options.errorprone.enabled.set(false)
}

tasks.register<JavaExec>("jcstress") {
    group = LifecycleBasePlugin.VERIFICATION_GROUP
    description = "Runs the jcstress concurrency tests (-Pjcstress.mode=sanity|quick|default|tough)."

    // Only what exists: jcstress lists every classpath folder, and fails on a missing one.
    classpath = jcstress.runtimeClasspath.filter { it.exists() }
    mainClass.set("org.openjdk.jcstress.Main")
    val reports = layout.buildDirectory.dir("reports/jcstress")
    outputs.dir(reports)
    outputs.upToDateWhen { false }
    val mode = providers.gradleProperty("jcstress.mode").orElse("quick")
    val tests = providers.gradleProperty("jcstress.tests")
    argumentProviders.add(
        CommandLineArgumentProvider {
            val selected = tests.orNull
            listOf("-m", mode.get(), "-r", reports.get().asFile.absolutePath) +
                (if (selected == null) emptyList() else listOf("-t", selected))
        },
    )
    workingDir = layout.buildDirectory.dir("jcstress").get().asFile
    doFirst {
        workingDir.mkdirs()
        // The verdict is read from the report below, so none may be left from an earlier run.
        reports.get().asFile.deleteRecursively()
    }
    // jcstress fails when a test meets a forbidden outcome. Its report is read as well, so that a
    // run that tested nothing (a -Pjcstress.tests filter that matches no test) fails too.
    doLast {
        val index = reports.get().file("index.html").asFile
        val rate =
            Regex("Overall pass rate:(?:</b>)?\\s*(\\d+)/(\\d+)")
                .find(if (index.isFile) index.readText() else "")
                ?: throw GradleException("jcstress wrote no report to $index")
        val (passed, total) = rate.destructured
        if (total.toInt() == 0) {
            throw GradleException("jcstress ran no test")
        }
        if (passed != total) {
            throw GradleException("jcstress: $passed of $total tests passed, see $index")
        }
        logger.lifecycle("jcstress: $passed of $total tests passed")
    }
}

// -Ptest.jvmArgs="..." gives the unit tests' JVM more options: CI runs the HTML parser's large-page
// tests with -Xint, where each of the parser's calls takes the most stack.
providers.gradleProperty("test.jvmArgs").orNull?.let { extra ->
    tasks.named<Test>("test") { jvmArgs(extra.split(' ').filter { it.isNotBlank() }) }
}

// PIT mutation testing of the fork's own code, one area at a time (-Ppit.area=...): each area's
// classes are mutated and only the tests named for it run against the mutants. The mutation
// workflow runs every area on a schedule; ./gradlew :zap:pitest -Ppit.area=scanner runs one here.
val pitAreas =
    mapOf(
        "spider-policy" to
            (
                listOf(
                    "org.zaproxy.zap.extension.adaptivespider.crawl.RiskClassifier*",
                    "org.zaproxy.zap.extension.adaptivespider.crawl.ActionPolicy*",
                    "org.zaproxy.zap.extension.adaptivespider.crawl.Redactor*",
                    "org.zaproxy.zap.extension.adaptivespider.crawl.RiskClass*",
                ) to listOf("org.zaproxy.zap.extension.adaptivespider.*")
            ),
        "spider-parsers" to
            (
                listOf(
                    "org.zaproxy.zap.extension.adaptivespider.crawl.Canonicali*",
                    "org.zaproxy.zap.extension.adaptivespider.crawl.HtmlPage*",
                    "org.zaproxy.zap.extension.adaptivespider.crawl.DeepPages*",
                    "org.zaproxy.zap.extension.adaptivespider.crawl.JsExtractor*",
                    "org.zaproxy.zap.extension.adaptivespider.crawl.FormFiller*",
                    "org.zaproxy.zap.extension.adaptivespider.crawl.FormModel*",
                    "org.zaproxy.zap.extension.adaptivespider.crawl.PatternGenerator*",
                    "org.zaproxy.zap.extension.adaptivespider.crawl.Json",
                    "org.zaproxy.zap.extension.adaptivespider.crawl.ValueClass*",
                ) to listOf("org.zaproxy.zap.extension.adaptivespider.*")
            ),
        "spider-sources" to
            (
                listOf(
                    "org.zaproxy.zap.extension.adaptivespider.crawl.HttpSources*",
                    "org.zaproxy.zap.extension.adaptivespider.crawl.OpenApiSample*",
                    "org.zaproxy.zap.extension.adaptivespider.crawl.ShapeFingerprinter*",
                    "org.zaproxy.zap.extension.adaptivespider.crawl.TemplateLearner*",
                    "org.zaproxy.zap.extension.adaptivespider.crawl.Evidence*",
                ) to listOf("org.zaproxy.zap.extension.adaptivespider.*")
            ),
        "spider-crawler-a-m" to
            (
                listOf("org.zaproxy.zap.extension.adaptivespider.crawl.Crawler*") to
                    listOf("org.zaproxy.zap.extension.adaptivespider.*")
            ),
        "spider-crawler-n-z" to
            (
                listOf("org.zaproxy.zap.extension.adaptivespider.crawl.Crawler*") to
                    listOf("org.zaproxy.zap.extension.adaptivespider.*")
            ),
        "scanner" to
            (
                listOf(
                    "org.parosproxy.paros.core.scanner.ThrottleBackOff*",
                    "org.parosproxy.paros.core.scanner.VariantParameterNames*",
                    "org.parosproxy.paros.core.scanner.ParameterNameProbes*",
                    "org.parosproxy.paros.core.scanner.VariantCutTails*",
                    "org.parosproxy.paros.core.scanner.CutTailProbes*",
                    "org.parosproxy.paros.core.scanner.StateDestroyingRequests*",
                    "org.zaproxy.zap.extension.ascan.FileExistenceScanRule*",
                ) to
                    listOf(
                        "org.parosproxy.paros.core.scanner.ThrottleBackOff*",
                        "org.parosproxy.paros.core.scanner.VariantParameterNames*",
                        "org.parosproxy.paros.core.scanner.ParameterNameProbes*",
                        "org.parosproxy.paros.core.scanner.VariantCutTails*",
                        "org.parosproxy.paros.core.scanner.CutTailProbes*",
                        "org.parosproxy.paros.core.scanner.AbstractAppParamPluginCutTails*",
                        "org.parosproxy.paros.core.scanner.StateDestroyingRequests*",
                        "org.zaproxy.zap.extension.ascan.FileExistenceScanRule*",
                    )
            ),
        "network" to
            (
                listOf(
                    "org.zaproxy.zap.network.CrawlResponseReuse*",
                    "org.zaproxy.zap.network.SpiderSignInWatch*",
                    "org.zaproxy.zap.network.BrowserRequestGuard*",
                    "org.zaproxy.zap.session.SessionHttpState*",
                ) to
                    listOf(
                        "org.zaproxy.zap.network.CrawlResponseReuse*",
                        "org.zaproxy.zap.network.SpiderSignInWatch*",
                        "org.zaproxy.zap.network.BrowserRequestGuard*",
                        "org.zaproxy.zap.session.SessionHttpState*",
                    )
            ),
        "reports" to
            (
                listOf(
                    "org.zaproxy.zap.extension.alert.Report*",
                    "org.zaproxy.zap.extension.alert.FindingsReport*",
                    "org.zaproxy.zap.extension.alert.AlertPrecision*",
                    "org.zaproxy.zap.extension.alert.RedactedAlertSummary*",
                ) to
                    listOf(
                        "org.zaproxy.zap.extension.alert.Report*",
                        "org.zaproxy.zap.extension.alert.FindingsReport*",
                        "org.zaproxy.zap.extension.alert.AlertPrecision*",
                        "org.zaproxy.zap.extension.alert.RedactedAlertSummary*",
                    )
            ),
    )
val pitArea = providers.gradleProperty("pit.area").orElse("scanner").get()

// The crawler is mutated in two halves, by the first letter of the method's name: in one area it
// takes longer than a hosted runner gives a job. The second half has the methods from n to z; the
// first has every other method, constructors and lambdas (lambda$...) among them.
val pitExcludedMethods =
    mapOf(
        "spider-crawler-a-m" to ('n'..'z').map { "$it*" },
        "spider-crawler-n-z" to
            (('a'..'m') + ('A'..'Z')).map { "$it*" } + listOf("<init>", "<clinit>", "\$*", "_*"),
    )

// The stand-in for wirezap-js-calls and the program itself, which buildRustTestPrograms builds (see
// test.gradle.kts): the crawl reads scripts with wirezap-js-calls extract.
val rustExe = if (System.getProperty("os.name").startsWith("Windows")) ".exe" else ""
val jsCallsFixture = rootProject.file("rust/target/debug/wirezap-js-calls-fixture$rustExe")
val jsReader = rootProject.file("rust/target/debug/wirezap-js-calls$rustExe")

pitest {
    val area = pitAreas[pitArea] ?: error("Unknown pit.area $pitArea, one of ${pitAreas.keys}")
    pitestVersion.set("1.31.0")
    junit5PluginVersion.set("1.2.3")
    // -Ppit.classes=... narrows an area to some of its classes, and -Ppit.tests=... to some of
    // its tests, for a quicker run while looking into a survivor.
    targetClasses.set(providers.gradleProperty("pit.classes").map { it.split(",") }.orElse(area.first))
    targetTests.set(providers.gradleProperty("pit.tests").map { it.split(",") }.orElse(area.second))
    excludedMethods.set(pitExcludedMethods[pitArea] ?: emptyList())
    // -Ppit.verbose=true shows what each mutation's test process prints.
    verbose.set(providers.gradleProperty("pit.verbose").map { it.toBoolean() }.orElse(false))
    // The GUI tests need a display; the mutation run never starts them, so the dialogs they test
    // are not mutated either.
    excludedTestClasses.set(listOf("*GuiUnitTest", "*FuzzTest", "*StressTest"))
    excludedClasses.set(listOf("*Dialog", "*Dialog\$*"))
    threads.set(providers.gradleProperty("pit.threads").map { it.toInt() }.orElse(2))
    outputFormats.set(listOf("XML", "HTML"))
    timestampedReports.set(false)
    exportLineCoverage.set(true)
    // A mutant that makes a crawl loop is killed by the time limit, not left to run.
    timeoutConstInMillis.set(10_000)
    providers.gradleProperty("pit.threshold").orNull?.let { mutationThreshold.set(it.toInt()) }
    reportDir.set(layout.buildDirectory.dir("reports/pitest/$pitArea"))
    // The tests' own stack size: some check that deep recursion ends in a refusal, not a crash,
    // and a larger stack would let it finish instead. The tests get the programs the test task
    // gives them too: the analyser's stand-in (rust/js-calls-fixture) and the reader of scripts.
    jvmArgs.set(
        listOf(
            "-Xmx1g",
            "-Dwirezap.test.jsCallsFixture=${jsCallsFixture.absolutePath}",
            "-Dwirezap.jsExtract=${jsReader.absolutePath}",
        ),
    )
}

tasks.named("pitest") {
    dependsOn("buildRustTestPrograms")
    inputs.files(jsCallsFixture, jsReader)
}

// The test runtime classpath in a file, for the programs in rust/ that run test classes:
// js-extract-check runs the Java reader of scripts it replaced against the one in Rust.
val writeTestRuntimeClasspath by tasks.registering {
    val file = layout.buildDirectory.file("test-runtime-classpath.txt")
    val classpath = sourceSets.test.get().runtimeClasspath
    inputs.files(classpath)
    outputs.file(file)
    doLast {
        file.get().asFile.writeText(classpath.files.joinToString(File.pathSeparator))
    }
}

tasks.register<JavaExec>("run") {
    group = ApplicationPlugin.APPLICATION_GROUP
    description = "Runs ZAP from source with the default add-ons, using the default dev home."

    val prepareRun = tasks.named<Copy>("prepareRun")
    dependsOn(prepareRun)

    mainClass.set("org.zaproxy.zap.ZAP")
    classpath = sourceSets["main"].runtimeClasspath
    workingDir(prepareRun.map { it.destinationDir })
    // The Adaptive Spider reads scripts with wirezap-js-calls extract, built from rust/.
    dependsOn("buildRustTestPrograms")
    systemProperty("wirezap.jsExtract", jsReader.absolutePath)
}

tasks.register<JavaExec>("runAddOnTests") {
    group = ApplicationPlugin.APPLICATION_GROUP
    description =
        "Runs ZAP from source, running all of the integration test plans of an add-on " +
        "(-PaddOn=<id>, optionally -PtestDir=<dir> and -Pcmd for command line mode)."

    mainClass.set("org.zaproxy.zap.ZAP")
    classpath = sourceSets["main"].runtimeClasspath
    workingDir = distDir

    val addOn = providers.gradleProperty("addOn")
    val testDir = providers.gradleProperty("testDir")
    val cmd = providers.gradleProperty("cmd")
    val extensionsDir = file("$rootDir/../zap-extensions/addOns")
    doFirst {
        if (!addOn.isPresent && !testDir.isPresent) {
            throw GradleException("Specify the add-on with -PaddOn=<id> or the directory with -PtestDir=<dir>.")
        }
        val dir =
            if (testDir.isPresent) {
                file(testDir.get())
            } else {
                val id = addOn.get()
                File(extensionsDir, "$id/${id}Test/src/main/zapHomeFiles/integration-tests/$id/plans")
            }
        if (!dir.isDirectory) {
            throw GradleException("The integration tests directory does not exist: $dir")
        }
        if (cmd.isPresent && cmd.get() != "false") {
            args("-cmd")
        }
        args("-autorundir", dir.absolutePath)
    }
}

listOf("jar", "jarDaily", "jarWithBom").forEach {
    tasks.named<Jar>(it) {
        isPreserveFileTimestamps = false
        isReproducibleFileOrder = true
        dirPermissions {
            unix("0755")
        }
        filePermissions {
            unix("0644")
        }

        val attrs =
            mapOf(
                "Main-Class" to "org.zaproxy.zap.ZAP",
                "Implementation-Version" to ToString({ archiveVersion.get() }),
                "WireZap-Version" to providers.gradleProperty("wirezapVersion").get(),
                "Create-Date" to creationDate,
                "Class-Path" to
                    ToString({
                        configurations.runtimeClasspath.get().files.stream().map {
                                file ->
                            "lib/${file.name}"
                        }.sorted().collect(Collectors.joining(" "))
                    }),
            )

        manifest {
            attributes(attrs)
        }

        if (System.getenv("ZAP_CHALK") != null) {
            doLast {
                providers.exec {
                    workingDir(rootDir)
                    executable("chalk")
                    args("insert", archiveFile.get().asFile)
                }
            }
        }
    }
}

val japicmp by tasks.registering(JapicmpTask::class) {
    group = LifecycleBasePlugin.VERIFICATION_GROUP
    description = "Checks ${project.name}.jar binary compatibility with latest version ($versionBC)."

    oldClasspath.from(zapJar(versionBC))
    newClasspath.from(tasks.named<Jar>(JavaPlugin.JAR_TASK_NAME))
    ignoreMissingClasses.set(true)

    var excludedDataFile = "$projectDir/gradle/japicmp.yaml"
    inputs.file(excludedDataFile)

    var excludedData = JapicmpExcludedData.from(excludedDataFile)
    packageExcludes.set(excludedData.packageExcludes)
    fieldExcludes.set(excludedData.fieldExcludes)
    classExcludes.set(excludedData.classExcludes)
    methodExcludes.set(excludedData.methodExcludes)

    richReport {
        destinationDir.set(layout.buildDirectory.dir("reports/japicmp"))
        reportName.set("japi.html")
        addDefaultRules.set(true)
        addRule(JApiChangeStatus.MODIFIED, AcceptMethodAbstractNowDefaultRule::class.java)
    }
}

tasks.named(LifecycleBasePlugin.CHECK_TASK_NAME) {
    dependsOn(japicmp)
}

tasks.named<Javadoc>("javadoc") {
    title = "Zed Attack Proxy"
    source =
        sourceSets["main"].allJava.matching {
            include("ch/**")
            include("org/parosproxy/**")
            include("org/zaproxy/**")
        }
    (options as StandardJavadocDocletOptions).run {
        links("https://docs.oracle.com/javase/8/docs/api/")
        encoding = "UTF-8"
        source("${java.targetCompatibility}")
    }
}

val langPack by tasks.registering(Zip::class) {
    group = LifecycleBasePlugin.BUILD_GROUP
    description = "Assembles the language pack for the Core Language Files add-on."

    archiveFileName.set(
        layout.buildDirectory.file("langpack/ZAP_${project.version}_language_pack.$versionLangFile.zaplang").get().asFile.absolutePath,
    )
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true

    into("lang") {
        from(File(distDir, "lang"))
        from("src/main/resources/org/zaproxy/zap/resources") {
            include("Messages.properties")
        }
    }
}

tasks.register<Copy>("copyLangPack") {
    group = "ZAP Misc"
    description = (
        "Copies the language pack into the Core Language Files add-on " +
            "(assumes zap-extensions repo is in same directory as zaproxy)."
    )

    from(langPack)
    into("$rootDir/../zap-extensions/addOns/coreLang/src/main/zapHomeFiles/lang/")
}

val copyWeeklyAddOns by tasks.registering(GradleBuildWithGitRepos::class) {
    group = "ZAP Misc"
    description = "Copies the weekly add-ons into plugin dir, built from local repos."

    repositoriesDirectory.set(rootDir.parentFile)
    repositoriesDataFile.set(file("src/main/weekly-add-ons.json"))
    cloneRepositories.set(false)
    updateRepositories.set(false)

    val outputDir = file("src/main/dist/plugin/")
    tasks {
        register("copyZapAddOn") {
            args.set(listOf("--into=$outputDir"))
        }
    }
}

val generateAllApiEndpoints by tasks.registering {
    group = "ZAP Misc"
    description = "Generates (and copies) the ZAP API endpoints for all languages."
}

listOf(
    "org.zaproxy.zap.extension.api.DotNetAPIGenerator",
    "org.zaproxy.zap.extension.api.GoAPIGenerator",
    "org.zaproxy.zap.extension.api.JavaAPIGenerator",
    "org.zaproxy.zap.extension.api.NodeJSAPIGenerator",
    "org.zaproxy.zap.extension.api.PhpAPIGenerator",
    "org.zaproxy.zap.extension.api.PythonAPIGenerator",
    "org.zaproxy.zap.extension.api.RustAPIGenerator",
    "org.zaproxy.zap.extension.api.WikiAPIGenerator",
).forEach {
    val langName = it.removePrefix("org.zaproxy.zap.extension.api.").removeSuffix("APIGenerator")
    val task =
        tasks.register<JavaExec>("generate${langName}ApiEndpoints") {
            group = "ZAP Misc"
            description = "Generates (and copies) the ZAP API endpoints for $langName."

            mainClass.set(it)
            classpath = sourceSets["main"].runtimeClasspath
            workingDir = file("$rootDir")
        }

    generateAllApiEndpoints {
        dependsOn(task)
    }
}

launch4j {
    setJarTask(tasks.named<Jar>("jar").get())
}

class ToString(private val callable: Callable<String>) {
    override fun toString() = callable.call()
}

fun zapJar(version: String): File {
    val oldGroup = group
    try {
        // https://discuss.gradle.org/t/is-the-default-configuration-leaking-into-independent-configurations/2088/6
        group = "virtual_group_for_japicmp"
        val conf = configurations.detachedConfiguration(dependencies.create("$oldGroup:$name:$version"))
        conf.isTransitive = false
        return conf.singleFile
    } finally {
        group = oldGroup
    }
}

tasks.register<UpdateLegalNotice>("updateLegalNotice") {
    group = "ZAP Misc"
    description = "Updates the third-party library table in LEGALNOTICE.md."

    configuration.set(configurations.runtimeClasspath)
    licensesFile.set(file("gradle/thirdPartyLicenses.yaml"))
    legalNoticeFile.set(rootProject.file("LEGALNOTICE.md"))
}
