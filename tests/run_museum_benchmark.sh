#!/bin/sh
# Run the packaged museum fixture with its two hostnames local to this invocation.
set -eu

tests=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
benchmark=$tests/benchmark_wirezap_museum.py
if [ "${1:-}" = "--shared-session" ]; then
    benchmark=$tests/benchmark_wirezap_museum_session.py
    shift
elif [ "${1:-}" = "--editions" ]; then
    benchmark=$tests/benchmark_wirezap_crawl_editions.py
    shift
fi
original_net=$(readlink /proc/self/ns/net)
hosts_dir=$(mktemp -d)
hosts_file=$hosts_dir/hosts
trap 'rm -f -- "$hosts_file"; rmdir -- "$hosts_dir"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
cat /etc/hosts > "$hosts_file"
printf '\n127.0.0.1 museum.localhost collections.museum.localhost ferry.museum.localhost\n' >> "$hosts_file"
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
