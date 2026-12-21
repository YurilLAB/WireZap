#!/usr/bin/env bash
# Runs ./gradlew with the given arguments, and runs it again (five attempts in all) when it failed
# only because a repository refused a download: Maven Central answers 429 when the hosted runners
# ask too often. Any other failure, a failing test included, ends at once with Gradle's status.
# The waits grow, and each has a random part, so jobs that started together (a matrix) do not all
# ask again at the same moment.
set -uo pipefail

log=$(mktemp) || exit 1
trap 'rm -f "$log"' EXIT

# With parallel tasks, a real failure can appear alongside a download error.
failed_checks() {
  grep -Eq -e 'There were failing tests|[0-9]+ tests? completed, [1-9][0-9]* failed| > .* FAILED$' \
    -e 'Dependency verification failed|failed verification|[Cc]hecksum (failed|mismatch)|Hash mismatch for file' "$log"
}

for attempt in 1 2 3 4 5; do
  ./gradlew "$@" 2>&1 | tee "$log"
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
    echo "::warning::A repository refused a download (attempt $attempt of 5); trying again."
    sleep $((attempt * 60 + RANDOM % 60))
  fi
done
exit "$status"
