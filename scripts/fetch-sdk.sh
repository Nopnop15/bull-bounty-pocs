#!/usr/bin/env bash
# Fetch the exact Bull SDK versions audited (29 Nov 2026) into ./sdk/
# and verify sha256 against https://www.bull.family/sdk/versions.json.
# The SDK files are Bull's code and are NOT committed to this repo.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p sdk

fetch() {
  local url="$1" file="$2" sha="$3"
  if [ -f "$file" ] && [ "$(sha256sum "$file" | cut -d' ' -f1)" = "$sha" ]; then
    echo "OK (already present, hash matches): $file"
    return
  fi
  echo "Downloading $url ..."
  curl -fsSL "$url" -o "$file"
  local got
  got="$(sha256sum "$file" | cut -d' ' -f1)"
  if [ "$got" != "$sha" ]; then
    echo "SHA256 MISMATCH for $file: got $got, expected $sha" >&2
    exit 1
  fi
  echo "OK: $file"
}

fetch "https://www.bull.family/sdk/v/2026-11-28-6b43c5be/bull.mjs" \
  "sdk/bull-20261128-6b43c5be.mjs" \
  "6b43c5be3cce4a1f0ac3206f51488731744ba973ebf9d40d2ebcac19340638bf"

fetch "https://www.bull.family/sdk/v/2026-11-29-16c19398/bull-solana.mjs" \
  "sdk/bull-solana-20261129-16c19398.mjs" \
  "16c19398d2ac2cdb93cf52613938e2a9ed02564aec7f131bb79fa9092ca9e627"

echo "SDK files ready in sdk/."
