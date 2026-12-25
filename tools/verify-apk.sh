#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 <path-to-apk>"
  exit 1
fi

APK="$1"
if [ ! -f "$APK" ]; then
  echo "File not found: $APK"
  exit 1
fi

echo "=== Verifying APK: $APK ==="
if command -v apksigner >/dev/null 2>&1; then
  apksigner verify --verbose --print-certs "$APK"
else
  echo "apksigner not in PATH; checking ZIP entries..."
  unzip -l "$APK" | grep -E "AndroidManifest.xml|classes.*\.dex|assets/apk_protection_manifest.json|\.so"
fi
