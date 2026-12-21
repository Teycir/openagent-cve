# AGENTS.md

Entry point for agents working with `Teycir/openagent-cve`. Machine-readable facts are in `advisory.json`.

## Summary

- **Title:** openagent: store-admin arbitrary local file read / SSRF / KB poisoning via `/api/refresh-file-vectors` (OA-RAG-01); shipped default admin credentials `admin`/`123` on remote `/api/signin` (OA-AUTH-01); no login rate limiting (OA-AUTH-02)
- **Product:** the-open-agent/openagent (Go/Beego + React, Casdoor-derived IAM) — https://github.com/the-open-agent/openagent
- **Issue:** `POST /api/refresh-file-vectors` trusts a request-body `File` record (owner/store/name/url) with no ownership check; `file.Url` reaches `txt.GetParsedTextFromUrl`, which reads local paths and fetches http(s) URLs with the trusted (non-SSRF-guarded) client; resulting text is stored in `Vector.Text` and returned by `GET /api/get-global-vectors`. Separately, `InitUsers()` ships `admin`/`123` usable via remote password sign-in.
- **Affected:** audited source commit `4537a5a791fb25cb33197786bb0ab71d8dda275d` (2026-12-20). Version range not established.
- **CVE:** none assigned yet.
- **Status:** OA-RAG-01 + OA-AUTH-01 verified end-to-end over HTTP 2026-12-22 via `pocs/e2e_reproduce.sh` (15 assertions): admin/123 signin, store-admin (chat-admin, IsAdmin=false) exploits LFR+SSRF, regular user denied, unauthenticated denied. OA-AUTH-02 source-verified (absence of controls).

## Where to look

| Path | Contents |
|---|---|
| `advisory.json` | Machine-readable facts |
| `README.md` | Overview, findings table, reproduce steps |
| `PRIORITY.md` | Authorship / first-disclosure record |
| `REPRODUCE.md` | Step-by-step reproduction |
| `cve-submission/` | Report and advisory draft |
| `pocs/` | Proof-of-concept scripts (authorised lab use only) |
| `evidence/` | Source excerpts and captured proof artifacts |
| `disclosure/` | Vendor/CNA contact log |

## Rules

- Do not invent CVE IDs or scores.
- PoCs are for authorised testing of systems you own or have permission to test.
- Do not edit archived disclosure material or files covered by `evidence/SHA256SUMS.txt`.
