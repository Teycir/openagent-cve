# PRIORITY.md — Authorship / first-disclosure record

## Researcher

- Handle: `teycir` (Teycir)
- Contact: via GitHub https://github.com/Teycir
- AI-use disclosure: LLM-assisted source audit and report drafting; all claims verified against source at the pinned commit and, where stated, by executed tests.

## Target

| Field | Value |
|---|---|
| Product | openagent (the-open-agent/openagent) |
| Repository | https://github.com/the-open-agent/openagent |
| Audited commit | `4537a5a791fb25cb33197786bb0ab71d8dda275d` |
| Commit date | 2026-12-20 |
| Audit window | 2026-12-20 → 2026-12-21 |
| Vendor security contact | admin@openagentai.org (per upstream SECURITY.md) |

## Findings and status

| ID | Finding | First identified | Evidence level | Disclosure status | CVE |
|---|---|---|---|---|---|
| OA-RAG-01 | Store-admin LFR/SSRF/KB poisoning via `/api/refresh-file-vectors` | 2026-12-21 | Verified E2E over HTTP 2026-12-22 (e2e_reproduce.sh, 15 assertions: admin + store-admin(chat-admin) exploit LFR/SSRF, regular+anonymous denied); Go test PASS | NOT SENT | none |
| OA-AUTH-01 | Default admin credentials `admin`/`123` on remote `/api/signin` | 2026-12-21 | Verified E2E 2026-12-22 (signin returned ok + session) | NOT SENT | none |
| OA-AUTH-02 | No rate limiting on `/api/signin` | 2026-12-21 | Source-verified (absence of controls) | NOT SENT | none |

## Prior-art check (2026-12-21)

- GitHub issues/PRs searched for `refresh-file-vectors`, store-admin/file/vector terms — no existing report found.
- Related but distinct: CVE-2026-145833 covers a separate SQLite fallback issue fixed by `362e20d`; not this finding.
- `GetParsedTextFromUntrustedUrl` / `DownloadUntrustedFile` (util/ssrf.go) show the project already has an SSRF-hardened path — the vulnerable endpoint simply does not use it.

## Integrity

`evidence/SHA256SUMS.txt` covers all evidence captures; verify with `sha256sum -c evidence/SHA256SUMS.txt` from the repo root.
