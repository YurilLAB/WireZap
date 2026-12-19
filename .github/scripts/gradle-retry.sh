#!/usr/bin/env bash
# Runs ./gradlew with the given arguments, and runs it again (three attempts in all) when it failed
# only because a repository refused a download: Maven Central answers 429 when the hosted runners
# ask too often. Any other failure, a failing test included, ends at once with Gradle's status.
set -uo pipefail

log=$(mktemp)
trap 'rm -f "$log"' EXIT
status=1
for attempt in 1 2 3; do
  ./gradlew "$@" 2>&1 | tee "$log"
  status=${PIPESTATUS[0]}
  if [ "$status" -eq 0 ]; then
    exit 0
  fi
  if ! grep -qE "Could not (GET|HEAD) '[^']+'\. Received status code (429|5[0-9][0-9]) from server" "$log"; then
    exit "$status"
  fi
  if [ "$attempt" -lt 3 ]; then
    echo "::warning::A repository refused a download (attempt $attempt of 3); trying again."
    sleep $((attempt * 60))
  fi
done
exit "$status"
