# Disclosure contact log — openagent

| Date (UTC) | Channel | Recipient | Subject | Status |
|---|---|---|---|---|
| 2026-12-21 | — | admin@openagentai.org (per SECURITY.md) | OA-RAG-01 / OA-AUTH-01 report | Draft only |
| 2026-12-22 19:01 | Email (Proton Mail) | admin@openagentai.org | Security report: openagent OA-RAG-01 (store-admin LFR/SSRF/KB poisoning) and OA-AUTH-01 (default admin/123) | **SENT** — message copy: [`disclosure/sent/2026-12-22-vendor-notice-openagentai.eml`](sent/2026-12-22-vendor-notice-openagentai.eml) |
| 2026-12-22 | VulnCheck submission form | VulnCheck | OA-RAG-01 | **SUBMITTED** — ID `631ac2a8-5d87-437a-ae59-29c3a4e9b835` |
| 2026-12-22 | VulnCheck submission form | VulnCheck | OA-AUTH-01 | **SUBMITTED** — ID `c9b2753d-8128-404b-aa46-6e05f822c238` |

## Vendor response tracking

| Field | Value |
|---|---|
| Sent date | 2026-12-22 19:01:30 UTC |
| Message-Id | `<EjDE-3D8s2pTAoU7diWtEkREMxNbDQeWiGHmXZ3R4Cuvj3UAP5Ja86omhO0JNWkE42rcTqSU0g_EreOlXPX86bI-an6aHiC1pZwrK00Xlso=@protonmail.com>` |
| Sent message copy | [`disclosure/sent/2026-12-22-vendor-notice-openagentai.eml`](sent/2026-12-22-vendor-notice-openagentai.eml) |
| Public report | https://github.com/Teycir/openagent-cve |
| Vendor acknowledgement | Awaiting response |
| Vendor fix / response | — |
| CVE / GHSA requested | No |
| Public disclosure date | 2026-12-22 (research pack published before vendor notice) |

## Notes

- Vendor security contact taken from upstream `SECURITY.md`: report to admin@openagentai.org.
- The research pack was published publicly at https://github.com/Teycir/openagent-cve before this notice was sent.
- GitHub Private Vulnerability Reporting availability on `the-open-agent/openagent` not checked.
- No CVE/GHSA requested or assigned. No CNA submission made.
- Prior-art check 2026-12-21: no existing report for the refresh-file-vectors issue; CVE-2026-145833 is a separate SQLite fallback issue.
