#!/usr/bin/env bash
# OA-AUTH-01 release check: fresh install accepts admin/123, survives restart,
# and optionally survives an upgrade to another binary using the same SQLite DB.
# Usage: ./release_auth_verify.sh <openagent-binary> <work-dir>
# Optional: UPGRADE_BIN=/path/to/next/openagent ./release_auth_verify.sh ...
# Authorised testing only. Localhost only.
set -euo pipefail

BIN="${1:?usage: $0 <openagent-binary> <work-dir>}"
WORK="${2:?usage: $0 <openagent-binary> <work-dir>}"
rm -rf "$WORK"; mkdir -p "$WORK"

start() {
  ( cd "$WORK"; exec env driverName=sqlite3 dataSourceName="$WORK/oa.db" dbName=openagent \
      nohup "$BIN" > "$WORK/openagent.log" 2>&1 < /dev/null ) &
  echo $! > "$WORK/openagent.pid"
  for i in $(seq 1 40); do
    curl -fsS --max-time 2 http://127.0.0.1:14000/api/health >/dev/null 2>&1 && return 0
    sleep 0.5
  done
  return 1
}

stop() {
  local p
  p="$(cat "$WORK/openagent.pid" 2>/dev/null || true)"
  [ -n "$p" ] && kill "$p" 2>/dev/null || true
  sleep 1
}

signin() {
  curl -s --max-time 8 -c "$WORK/cookies" -X POST http://127.0.0.1:14000/api/signin \
    -H 'Content-Type: application/json' -d '{"username":"admin","password":"123"}' > "$WORK/signin.json"
  jq -e '.status=="ok"' "$WORK/signin.json" >/dev/null
}

hashdb() {
  python3 - "$WORK/oa.db" <<'PY'
import sqlite3, sys
c = sqlite3.connect('file:' + sys.argv[1] + '?mode=ro', uri=True)
row = c.execute("select password_hash from user where name='admin'").fetchone()
print(row[0] if row else 'MISSING')
PY
}

start || { echo "FAIL_START"; tail -10 "$WORK/openagent.log"; exit 1; }
signin || { echo "FAIL_SIGNIN_FRESH"; cat "$WORK/signin.json"; stop; exit 1; }
echo "FRESH_SIGNIN_OK hash=$(hashdb)"
H1="$(hashdb)"
stop

start || { echo "FAIL_RESTART"; tail -10 "$WORK/openagent.log"; exit 1; }
signin || { echo "FAIL_SIGNIN_RESTART"; cat "$WORK/signin.json"; stop; exit 1; }
echo "RESTART_SIGNIN_OK hash=$(hashdb) same=$([ "$H1" = "$(hashdb)" ] && echo yes || echo no)"
H2="$(hashdb)"
stop

if [ -n "${UPGRADE_BIN:-}" ]; then
  BIN="$UPGRADE_BIN"
  start || { echo "FAIL_UPGRADE"; tail -10 "$WORK/openagent.log"; exit 1; }
  signin || { echo "FAIL_SIGNIN_UPGRADE"; cat "$WORK/signin.json"; stop; exit 1; }
  echo "UPGRADE_SIGNIN_OK hash=$(hashdb) same=$([ "$H2" = "$(hashdb)" ] && echo yes || echo no)"
  stop
fi
