#!/usr/bin/env bash
# Rakit aset rilis ke release/. Pemakaian: scripts/build-release.sh
set -euo pipefail
cd "$(dirname "$0")/.."
V=$(cat VERSION); N=ftssh-slowdns-$V

command -v go >/dev/null || { echo "butuh Go untuk build binary" >&2; exit 1; }
rm -rf release; mkdir -p "release/$N/bin"
for arch in linux-amd64 linux-arm64; do
  echo "build $arch ..."
  CGO_ENABLED=0 GOOS=linux GOARCH=${arch#linux-} go build -trimpath -ldflags='-s -w' \
    -o "release/$N/bin/ftssh-server-$arch" ./cmd/ftssh-server
  CGO_ENABLED=0 GOOS=linux GOARCH=${arch#linux-} go build -trimpath -ldflags='-s -w' \
    -o "release/$N/bin/ftssh-client-$arch" ./cmd/ftssh-client
done
cp -R panel scripts templates android qtypes.json VERSION README.md PROTOCOL.md LICENSE install.sh "release/$N/"
find "release/$N" -name __pycache__ -prune -exec rm -rf {} +
rm -rf "release/$N/android/app/build" "release/$N/android/build" "release/$N/android/.gradle" "release/$N/android/local.properties"
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime='2026-01-01' -C release -cf - "$N" | gzip -9n > "release/$N.tar.gz"
rm -rf "release/$N"
H=$(sha256sum "release/$N.tar.gz" | cut -d' ' -f1)
sed "s/@VERSION@/$V/;s/@BUNDLE_SHA256@/$H/" install.sh > release/install.sh
chmod +x release/install.sh
ASSETS=("$N.tar.gz" install.sh)
if [ -f "android/app/build/outputs/apk/debug/app-debug.apk" ]; then
  cp "android/app/build/outputs/apk/debug/app-debug.apk" release/ftssh-slowdns.apk
  ASSETS+=(ftssh-slowdns.apk)
fi
(cd release && sha256sum "${ASSETS[@]}" > SHA256SUMS)
ls -l release
