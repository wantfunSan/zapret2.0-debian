#!/bin/bash
set -euo pipefail
cd "$(dirname -- "$0")"
arch=${1:-$(dpkg --print-architecture)}
case "$arch" in amd64|arm64) ;; *) echo "Архитектура $arch не поддерживается" >&2; exit 1 ;; esac
sha256sum --check SHA256SUMS
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
base=$d/usr/lib/zapret-dy
doc=$d/usr/share/doc/zapret-dy
mkdir -p "$d"/{DEBIAN,etc/zapret-dy,usr/bin,usr/lib/systemd/system} "$base" "$doc"
cp -R app/. "$base/"
cp -R etc/. "$d/etc/zapret-dy/"
install -m 755 "nfqws2-$arch" "$base/nfqws2"
install -m 755 service.sh "$d/usr/bin/zapret-dy"
install -m 644 zapret-dy.service "$d/usr/lib/systemd/system/"
install -m 644 README.md "$doc/README.md"
install -m 644 LICENSE-zapret2.txt "$doc/copyright"
install -m 755 postinst prerm postrm "$d/DEBIAN/"
sed "s/@ARCH@/$arch/" control > "$d/DEBIAN/control"
(cd "$d" && find etc -type f -printf '/%p\n' | sort) > "$d/DEBIAN/conffiles"
find "$d" -type d -exec chmod 755 {} +
find "$d/etc" "$base" -type f ! -name nfqws2 -exec chmod 644 {} +
dpkg-deb --root-owner-group -Zxz -z6 --build "$d" "zapret-dy_2.0.0-2_${arch}.deb"
