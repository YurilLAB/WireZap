#!/bin/sh
# Run the crawler-pitfalls benchmark with the fixture's host names local to this invocation.
# Every name, the look-alike hosts included, maps to loopback in a network namespace of its own,
# so a request that escapes the scope reaches the fixture and is logged instead of leaving the machine.
set -eu

tests=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
benchmark=$tests/benchmark_wirezap_crawler_pitfalls.py
original_net=$(readlink /proc/self/ns/net)
names=$(cd "$tests" && python3 -c 'from fixture_wirezap_crawler_pitfalls import HOST_NAMES; print(" ".join(HOST_NAMES))')
hosts_dir=$(mktemp -d)
hosts_file=$hosts_dir/hosts
trap 'rm -f -- "$hosts_file"; rmdir -- "$hosts_dir"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
cat /etc/hosts > "$hosts_file"
printf '\n127.0.0.1 %s\n' "$names" >> "$hosts_file"
chmod 444 "$hosts_file"

# The bind mount must be private before the new hosts file is mounted.
unshare --user --map-root-user --mount --propagation private --net --kill-child -- \
    /bin/sh -ec '
        mount --bind "$1" /etc/hosts
        tests=$2
        original_net=$3
        benchmark=$4
        shift 4
        exec python3 "$tests/with_loopback_only.py" --inside "$original_net" \
            python3 "$benchmark" "$@"
    ' sh "$hosts_file" "$tests" "$original_net" "$benchmark" "$@"
