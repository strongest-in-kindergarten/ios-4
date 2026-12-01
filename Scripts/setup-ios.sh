#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
# Also prepare the TLS fixture here so older workflows that still call this
# setup step can run the new HTTPS test correctly.
bash Scripts/setup-test-tls.sh
command -v xcodegen >/dev/null || { echo 'XcodeGen is required (brew install xcodegen)' >&2; exit 1; }
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
curl -fL --retry 2 -o "$tmp/lib.zip" 'https://github.com/XTLS/libXray/releases/download/v26.11.9/libxray-apple-cgo.zip'
echo '7c58346709f1856782a48d8f9926fb815c8ad1bbaf9e5d9dec4ee0cd1f41ed6f  '"$tmp/lib.zip" | shasum -a 256 -c -
unzip -q "$tmp/lib.zip" -d "$tmp"
mkdir -p Vendor
rm -rf Vendor/LibXray.xcframework
mv "$tmp/libxray-apple-cgo/LibXray.xcframework" Vendor/
xcodegen generate
