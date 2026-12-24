# Disclosure contact log — openagent

| Date (UTC) | Channel | Recipient | Subject | Status |
|---|---|---|---|---|
| 2026-12-21 | — | admin@openagentai.org (per SECURITY.md) | OA-RAG-01 / OA-AUTH-01 report | Draft only |
| 2026-12-22 19:01 | Email (Proton Mail) | admin@openagentai.org | Security report: openagent OA-RAG-01 (store-admin LFR/SSRF/KB poisoning) and OA-AUTH-01 (default admin/123) | **SENT** — message copy: [`disclosure/sent/2026-12-22-vendor-notice-openagentai.eml`](sent/2026-12-22-vendor-notice-openagentai.eml) |
| 2026-12-22 | VulnCheck submission form | VulnCheck | OA-RAG-01 | **SUBMITTED** — ID `631ac2a8-5d87-437a-ae59-29c3a4e9b835` |
| 2026-12-22 | VulnCheck submission form | VulnCheck | OA-AUTH-01 | **SUBMITTED** — ID `c9b2753d-8128-404b-aa46-6e05f822c238` |
| 2026-12-23 | GitHub issue | the-open-agent/openagent#2517 | Email admin@openagentai.org not accessible | **OPEN** — no comments |
| 2026-12-23 09:46 | Email (Proton Mail, Fwd) | hsluoyz@gmail.com (Yang Luo, top maintainer) | Fwd: Security report OA-RAG-01 / OA-AUTH-01 — notes admin@openagentai.org bounced | **SENT** — message copy: [`disclosure/sent/2026-12-23-vendor-notice-hsluoyz.eml`](sent/2026-12-23-vendor-notice-hsluoyz.eml) |
| 2026-12-24 | GitHub issue | the-open-agent/openagent#2519 | OA-RAG-01 public reference for VulnCheck (631ac2a8) | **OPEN** |
| 2026-12-24 | GitHub issue | the-open-agent/openagent#2520 | OA-AUTH-01 public reference for VulnCheck (c9b2753d) | **OPEN** |

## Vendor response tracking

| Field | Value |
|---|---|
| Sent date | 2026-12-22 19:01:30 UTC |
| Message-Id | `<EjDE-3D8s2pTAoU7diWtEkREMxNbDQeWiGHmXZ3R4Cuvj3UAP5Ja86omhO0JNWkE42rcTqSU0g_EreOlXPX86bI-an6aHiC1pZwrK00Xlso=@protonmail.com>` |
| Sent message copy | [`disclosure/sent/2026-12-22-vendor-notice-openagentai.eml`](sent/2026-12-22-vendor-notice-openagentai.eml) |
| Public report | https://github.com/Teycir/openagent-cve |
| Vendor acknowledgement | **BOUNCED** — `admin@openagentai.org` mailbox inaccessible (observed 2026-12-23); follow-up issue opened: https://github.com/the-open-agent/openagent/issues/2517 |
| Vendor fix / response | — |
| CVE / GHSA requested | Yes — VulnCheck (OA-RAG-01 `631ac2a8-5d87-437a-ae59-29c3a4e9b835`, OA-AUTH-01 `c9b2753d-8128-404b-aa46-6e05f822c238`), validated 2026-12-24, pending assignment |
| Public disclosure date | 2026-12-22 (research pack published before vendor notice) |

## Notes

- Vendor security contact taken from upstream `SECURITY.md`: report to admin@openagentai.org — **bounced 2026-12-23**.
- Alternate maintainer emails identified from `the-open-agent` org repos (commit authors / public profiles, 2026-12-23):
  - `hsluoyz@gmail.com` — Yang Luo; top committer across openagent, openagent-website, data, agentbench, office-tool-use, oss-skills, openagent-miniprogram, dashscope-go-sdk
  - `msericogo@hotmail.com` — Antony Miller (`mserico`), org member, blog https://openagentai.org
  - `3235467914@qq.com` — NianJiu (`NianJiuZst`), org member, public profile email
  - Other commit-author emails in org repos: `nomeguy@qq.com` (Gucheng Wang), `zhihao.huang.1997@gmail.com` (Zuch Huang), `wangharp@gmail.com` (Oratis), `3208577314@qq.com` (root1024-l), `2305927848@qq.com` (Paperlz), `jasonbuildai@gmail.com` (Jason Cat), `n.kan.f@outlook.com` (nkAnF)
  - `bot@casbin.org` is automation (casbin-bot) — not a human contact.
- The research pack was published publicly at https://github.com/Teycir/openagent-cve before this notice was sent.
- GitHub Private Vulnerability Reporting availability on `the-open-agent/openagent` not checked.
- No CVE/GHSA requested or assigned. No CNA submission made.
- Prior-art check 2026-12-21: no existing report for the refresh-file-vectors issue; CVE-2026-145833 is a separate SQLite fallback issue.
