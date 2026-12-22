#!/usr/bin/env bash
# Download official openagent Linux x86_64 release assets and verify them
# against the publisher's release checksum file before running any PoC.
# Usage: ./verify_release_binaries.sh <output-dir> [version ...]
# Default versions: 2.94.3 2.94.4 2.95.1
# Authorised testing only.
set -euo pipefail

OUT="${1:?usage: $0 <output-dir> [version ...]}"
shift || true
VERSIONS=("$@")
if [ "${#VERSIONS[@]}" -eq 0 ]; then
  VERSIONS=(2.94.3 2.94.4 2.95.1)
fi
REPO="the-open-agent/openagent"
mkdir -p "$OUT"

for v in "${VERSIONS[@]}"; do
  base="https://github.com/${REPO}/releases/download/v${v}"
  echo "== v${v} =="
  curl -fsSL --max-time 120 "$base/openagent_${v}_checksums.txt" -o "$OUT/publisher_checksums_v${v}.txt"
  curl -fsSL --max-time 300 "$base/openagent_linux_x86_64" -o "$OUT/openagent_${v}"
  expected="$(awk '$2=="openagent_linux_x86_64"{print $1}' "$OUT/publisher_checksums_v${v}.txt")"
  actual="$(sha256sum "$OUT/openagent_${v}" | awk '{print $1}')"
  if [ -z "$expected" ] || [ "$expected" != "$actual" ]; then
    echo "MISMATCH v${v}: expected=${expected:-missing} actual=${actual}"
    exit 1
  fi
  echo "MATCH v${v} sha256=${actual} openagent=${OUT}/openagent_${v}"
done
