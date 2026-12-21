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
mkdir -p "$dest"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
jpackage --type deb --name WireZap --app-version "$version" \
    --vendor YurilLAB --description "WireZap desktop" --dest "$work" \
    --input "$payload" --main-jar "$(basename "$jar")" \
    --icon zap/src/main/resources/resource/zap256x256.png \
    --jlink-options '--strip-debug --no-man-pages --no-header-files --compress=2' \
    --linux-package-name wirezap --linux-app-category devel --linux-shortcut \
    --linux-package-deps 'libfontconfig1, fonts-dejavu-core' \
    --linux-menu-group Development --linux-deb-maintainer 258545530+YurilLAB@users.noreply.github.com \
    --about-url https://github.com/YurilLAB/WireZap
# Let dpkg own the menu entry. jpackage's xdg-desktop-menu scripts fail on a
# minimal install without a system menu directory. Keep its runtime and dependencies.
template="$work/wirezap_${version}-1_amd64.deb"
root="$work/package"
dpkg-deb --extract "$template" "$root"
mkdir -p "$root/DEBIAN" "$root/usr/share/applications"
dpkg-deb --field "$template" > "$root/DEBIAN/control"
entry=wirezap-WireZap.desktop
mv "$root/opt/wirezap/lib/$entry" "$root/usr/share/applications/$entry"
test -x "$root/opt/wirezap/lib/app/tools/wirezap-js-calls"
deb="$dest/WireZap_${version}_Linux_amd64.deb"
dpkg-deb --build --root-owner-group "$root" "$deb"
dpkg-deb --info "$deb"
