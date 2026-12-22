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
| OA-RAG-01 | Store-admin LFR/SSRF/KB poisoning via `/api/refresh-file-vectors` | 2026-12-21 | Verified 2026-12-22 with real Casdoor OAuth: controlled-deployment config marker read, SSRF from isolated container (172.30.0.10:19002), cross-tenant poisoning of victim1/tenant-victim-store, cross-tenant deletion on master 4537a5a. Official release binaries v2.94.3/v2.94.4/v2.95.1 pass full script with poisoning (deletion does not occur on release tags due to owner-scoped delete). Affected v1.742.0–v2.95.1 + master. Evidence: `evidence/captures/casdoor-real/`, `evidence/captures/release/` | SENT 2026-12-22 19:01 UTC; awaiting ack | none |
| OA-AUTH-01 | Default admin credentials `admin`/`123` on remote `/api/signin` | 2026-12-21 | Verified 2026-12-22 on official release binaries v2.94.3/v2.94.4/v2.95.1: fresh signin OK, restart OK with same bcrypt hash, v2.94.4->v2.95.1 upgrade OK with same hash (password preserved). Affected v1.778.0–v2.95.1 + master | SENT 2026-12-22 19:01 UTC; awaiting ack | none |
| OA-AUTH-02 | No rate limiting on `/api/signin` | 2026-12-21 | **Dropped as independent CVE candidate**; supporting hardening note only | Not sent as separate finding | none |

## Disclosure record

- 2026-12-22: research pack published publicly at https://github.com/Teycir/openagent-cve.
- 2026-12-22 19:01 UTC: vendor notice sent from teycir@protonmail.com to admin@openagentai.org. Sent message copy: [`disclosure/sent/2026-12-22-vendor-notice-openagentai.eml`](disclosure/sent/2026-12-22-vendor-notice-openagentai.eml). Awaiting acknowledgement.

## Prior-art check (2026-12-21)

- GitHub issues/PRs searched for `refresh-file-vectors`, store-admin/file/vector terms — no existing report found.
- Related but distinct: CVE-2026-145833 covers a separate SQLite fallback issue fixed by `362e20d`; not this finding.
- `GetParsedTextFromUntrustedUrl` / `DownloadUntrustedFile` (util/ssrf.go) show the project already has an SSRF-hardened path — the vulnerable endpoint simply does not use it.

## Integrity

`evidence/SHA256SUMS.txt` covers all evidence captures; verify with `sha256sum -c evidence/SHA256SUMS.txt` from the repo root.
