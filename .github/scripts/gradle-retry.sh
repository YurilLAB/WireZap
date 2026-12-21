#!/usr/bin/env bash
# Runs ./gradlew with the given arguments, and runs it again (five attempts in all) when it failed
# only because a repository refused a download: Maven Central answers 429 when the hosted runners
# ask too often. Any other failure, a failing test included, ends at once with Gradle's status.
# The waits grow, and each has a random part, so jobs that started together (a matrix) do not all
# ask again at the same moment.
#
# Maven Central limits each address, and a runner keeps its address, so waiting alone did not help:
# five attempts over twelve minutes were all refused. After a refusal the next attempts fetch from
# Google's mirror of Maven Central first, and from the repositories the build names after it.
# Gradle's dependency verification (gradle/verification-metadata.xml) checks every file against its
# recorded SHA-256 whichever repository served it, so the mirror cannot change what is built.
set -uo pipefail

log=$(mktemp) || exit 1
mirror=$(mktemp --suffix=.init.gradle.kts) || exit 1
trap 'rm -f "$log" "$mirror"' EXIT
cat > "$mirror" <<'KTS'
val mirror = "https://maven-central.storage-download.googleapis.com/maven2/"

fun RepositoryHandler.mirrorFirst() {
    val repository = maven {
        name = "MavenCentralMirror"
        setUrl(mirror)
    }
    remove(repository)
    addFirst(repository)
}

beforeSettings {
    // Plugins come from the Gradle Plugin Portal, which sends the requests for most of their files to
    // Maven Central. A build that names no plugin repository uses the portal alone: keep it, after the
    // mirror.
    val named = pluginManagement.repositories.isNotEmpty()
    pluginManagement.repositories.mirrorFirst()
    if (!named) {
        pluginManagement.repositories.gradlePluginPortal()
    }
}

settingsEvaluated {
    dependencyResolutionManagement.repositories.mirrorFirst()
}

allprojects {
    afterEvaluate {
        // Only where the build names repositories of its own (buildSrc): elsewhere the settings' apply.
        if (repositories.isNotEmpty()) {
            repositories.mirrorFirst()
        }
    }
}
KTS

init=()

# With parallel tasks, a real failure can appear alongside a download error.
failed_checks() {
  grep -Eq -e 'There were failing tests|[0-9]+ tests? completed, [1-9][0-9]* failed| > .* FAILED$' \
    -e 'Dependency verification failed|failed verification|[Cc]hecksum (failed|mismatch)|Hash mismatch for file' "$log"
}

for attempt in 1 2 3 4 5; do
  ./gradlew "${init[@]}" "$@" 2>&1 | tee "$log"
  results=("${PIPESTATUS[@]}")
  status=${results[0]}
  if ((results[1] != 0)); then exit "${results[1]}"; fi
  if [ "$status" -eq 0 ]; then
    exit 0
  fi
  if failed_checks || ! grep -qE "^[[:space:]]*> Could not (GET|HEAD) '[^']+'\. Received status code (429|5[0-9][0-9]) from server" "$log"; then
    exit "$status"
  fi
  if [ "$attempt" -lt 5 ]; then
    echo "::warning::A repository refused a download (attempt $attempt of 5); trying again, from Google's mirror of Maven Central first."
    init=(--init-script "$mirror")
    sleep $((attempt * 30 + RANDOM % 30))
  fi
done
exit "$status"
