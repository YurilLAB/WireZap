#!/usr/bin/env bash
# Wrap the verified Linux distribution with a private JRE and desktop entry.
set -euo pipefail
payload=${1:?Expected unpacked Linux distribution}
dest=${2:?Expected package output directory}
version=$(sed -n 's/^wirezapVersion=//p' gradle.properties)
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && -x "$payload/tools/wirezap-js-calls" ]]
jars=("$payload"/zap-*.jar)
[[ ${#jars[@]} -eq 1 && -f "${jars[0]}" ]]
jar=${jars[0]}
jpackage --type deb --name WireZap --app-version "$version" \
    --vendor YurilLAB --description "WireZap desktop" --dest "$dest" \
    --input "$payload" --main-jar "$(basename "$jar")" \
    --icon zap/src/main/resources/resource/zap256x256.png \
    --jlink-options '--strip-debug --no-man-pages --no-header-files --compress=2' \
    --linux-package-name wirezap --linux-app-category devel --linux-shortcut \
    --linux-package-deps 'libfontconfig1, fonts-dejavu-core' \
    --linux-menu-group Development --linux-deb-maintainer 258545530+YurilLAB@users.noreply.github.com \
    --about-url https://github.com/YurilLAB/WireZap
deb="$dest/WireZap_${version}_Linux_amd64.deb"
mv "$dest/wirezap_${version}-1_amd64.deb" "$deb"
dpkg-deb --info "$deb"
