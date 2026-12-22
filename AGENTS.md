# AGENTS.md

Entry point for agents working with `Teycir/openagent-cve`. Machine-readable facts are in `advisory.json`.

## Summary

- **Title:** openagent: store-admin arbitrary local file read / SSRF / KB poisoning via `/api/refresh-file-vectors` (OA-RAG-01); shipped default admin credentials `admin`/`123` on remote `/api/signin` (OA-AUTH-01). OA-AUTH-02 is a hardening note, not a separate CVE claim.
- **Product:** the-open-agent/openagent (Go/Beego + React, Casdoor-derived IAM) — https://github.com/the-open-agent/openagent
- **Issue:** `POST /api/refresh-file-vectors` trusts a request-body `File` record (owner/store/name/url) with no ownership check; `file.Url` reaches `txt.GetParsedTextFromUrl`, which reads local paths and fetches http(s) URLs with the trusted (non-SSRF-guarded) client; resulting text is stored in `Vector.Text` and returned by `GET /api/get-global-vectors`. Separately, `InitUsers()` ships `admin`/`123` usable via remote password sign-in.
- **Affected:** OA-RAG-01 v1.742.0–v2.95.1 + master `4537a5a` (release binaries v2.94.3/v2.94.4/v2.95.1 tested); OA-AUTH-01 v1.778.0–v2.95.1 + master (release binaries v2.94.3/v2.94.4/v2.95.1 tested, fresh/restart/upgrade).
- **CVE:** none assigned yet.
- **Status:** OA-RAG-01 verified with real Casdoor OAuth (`pocs/casdoor_reproduce.sh`): store-admin (`chat-admin`, `isAdmin=false`) denied on global-only endpoints but exfiltrates controlled-deployment config, SSRF from isolated internal container, and poisons an independent tenant's store; cross-tenant deletion proven on master `4537a5a` (not on release tags v2.94.x/v2.95.1, where poisoning still works). OA-AUTH-01 verified on official release binaries including restart and upgrade (credential preserved). OA-AUTH-02 dropped as independent finding.

## Where to look

| Path | Contents |
|---|---|
| `advisory.json` | Machine-readable facts |
| `README.md` | Overview, findings table, verification summary |
| `PRIORITY.md` | Authorship / first-disclosure record |
| `REPRODUCE.md` | Step-by-step reproduction and version evidence |
| `cve-submission/` | Two submission packages (`OA-RAG-01/`, `OA-AUTH-01/`) and self-review |
| `pocs/` | Proof-of-concept scripts (authorised lab use only) |
| `evidence/` | Source excerpts and captured proof artifacts |
| `disclosure/` | Vendor/CNA contact log |

## Rules

- Do not invent CVE IDs or scores.
- PoCs are for authorised testing of systems you own or have permission to test.
- Do not edit archived disclosure material or files covered by `evidence/SHA256SUMS.txt`.
