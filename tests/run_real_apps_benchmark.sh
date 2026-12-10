#!/bin/sh
# Crawl real applications in Docker with the spiders, one fresh application per run.
#
#   tests/run_real_apps_benchmark.sh <installation> <rows.jsonl> <run> [<run> ...]
#
# A run is app:engine:state[:readOnly], for example dvwa:spiderAdaptive:signed-in,
# wordpress:spider:anonymous or wordpress:spiderAdaptive:signed-in:readOnly. Apps: dvwa, wordpress,
# juice-shop (anonymous only). Engines: spiderAdaptive, spider.
#
# Before each run the application's containers are removed with their volumes and started again from the
# pinned images below, published on loopback only, so every spider meets the same fresh application. The
# harness (tests/benchmark_wirezap_real_apps.py) then installs it, reads its reference pages and crawls it
# through a logging proxy. Set WIREZAP_HARNESS to a command prefix to run the harness elsewhere, for example
# in a container with Java: WIREZAP_HARNESS="docker run --rm --network host -v $PWD:/src -w /src lab-image".
# Needs Docker. Removes only the containers and the network it creates (was-*), never images.
set -eu

DVWA_IMAGE=vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7
WORDPRESS_IMAGE=wordpress@sha256:cad5666ec7ba60e52a145a8626ee463aa11bdfc4c256deb700f8fcea597b94ac
MARIADB_IMAGE=mariadb@sha256:f9c8e1499321d4fef75cd16828bfa6e64a108710ab50c27a27e27812f22afc24
JUICE_SHOP_IMAGE=bkimminich/juice-shop@sha256:4ad6595d7d2163136f8e54aaf6a38dea37aa1d470f46cd4da1160e659f6ccccd
NETWORK=was-apps

[ $# -ge 3 ] || { sed -n '2,15p' "$0"; exit 2; }
installation=$1
output=$2
shift 2
tests=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)

remove_apps() {
    for name in was-dvwa was-wp was-wpdb was-juice; do
        docker rm -f -v "$name" >/dev/null 2>&1 || true
    done
}

wait_for() {
    # The application's page answers 200 on loopback within the time given (WordPress answers 500 until its
    # database is up, Juice Shop closes connections while it starts).
    url=$1
    seconds=$2
    while [ "$seconds" -gt 0 ]; do
        if python3 -c 'import sys, urllib.request
try:
    urllib.request.urlopen(sys.argv[1], timeout=3)
except Exception:
    sys.exit(1)' "$url"; then
            return 0
        fi
        sleep 2
        seconds=$((seconds - 2))
    done
    echo "the application at $url did not answer" >&2
    return 1
}

start_app() {
    remove_apps
    docker network inspect "$NETWORK" >/dev/null 2>&1 || docker network create "$NETWORK" >/dev/null
    case $1 in
        dvwa)
            docker run -d --name was-dvwa --network "$NETWORK" -p 127.0.0.1:18081:80 "$DVWA_IMAGE" >/dev/null
            wait_for http://127.0.0.1:18081/login.php 180
            ;;
        wordpress)
            secret=$(python3 -c 'import secrets; print(secrets.token_hex(16))')
            docker run -d --name was-wpdb --network "$NETWORK" -e MARIADB_DATABASE=wordpress \
                -e MARIADB_USER=wordpress -e MARIADB_PASSWORD="$secret" -e MARIADB_RANDOM_ROOT_PASSWORD=1 \
                "$MARIADB_IMAGE" >/dev/null
            # WordPress builds absolute links from its address: the harness's proxy listens on it (18092).
            docker run -d --name was-wp --network "$NETWORK" -p 127.0.0.1:18082:80 \
                -e WORDPRESS_DB_HOST=was-wpdb -e WORDPRESS_DB_USER=wordpress -e WORDPRESS_DB_PASSWORD="$secret" \
                -e WORDPRESS_DB_NAME=wordpress \
                -e WORDPRESS_CONFIG_EXTRA="define('WP_HOME','http://127.0.0.1:18092'); define('WP_SITEURL','http://127.0.0.1:18092'); define('WP_HTTP_BLOCK_EXTERNAL', true); define('AUTOMATIC_UPDATER_DISABLED', true);" \
                "$WORDPRESS_IMAGE" >/dev/null
            wait_for http://127.0.0.1:18082/wp-admin/install.php 180
            ;;
        juice-shop)
            docker run -d --name was-juice --network "$NETWORK" -p 127.0.0.1:18083:3000 "$JUICE_SHOP_IMAGE" >/dev/null
            wait_for http://127.0.0.1:18083/ftp 180
            ;;
        *)
            echo "unknown app $1" >&2
            return 2
            ;;
    esac
}

status=0
for run in "$@"; do
    app=$(echo "$run" | cut -d: -f1)
    engine=$(echo "$run" | cut -d: -f2)
    state=$(echo "$run" | cut -d: -f3)
    mode=$(echo "$run" | cut -d: -f4)
    set -- --app "$app" --engine "$engine" --output "$output"
    [ "$state" = signed-in ] && set -- "$@" --signed-in
    [ -n "$mode" ] && set -- "$@" --action-mode "$mode"
    case $app in
        dvwa) set -- "$@" --upstream http://127.0.0.1:18081 --proxy-port 18091 ;;
        wordpress) set -- "$@" --upstream http://127.0.0.1:18082 --proxy-port 18092 --host-header 127.0.0.1:18092 ;;
        juice-shop) set -- "$@" --upstream http://127.0.0.1:18083 --proxy-port 18093 ;;
    esac
    echo "== $run" >&2
    start_app "$app"
    # shellcheck disable=SC2086
    ${WIREZAP_HARNESS:-} python3 "$tests/benchmark_wirezap_real_apps.py" "$installation" "$@" ${WIREZAP_REAL_APPS_ARGS:-} \
        >/dev/null || status=1
done
remove_apps
docker network rm "$NETWORK" >/dev/null 2>&1 || true
exit $status
