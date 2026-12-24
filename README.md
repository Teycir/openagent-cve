# openagent-cve

Security research against **[the-open-agent/openagent](https://github.com/the-open-agent/openagent)** — an open-source AI agent / RAG platform (Go/Beego backend on port 14000, React frontend, Casdoor-derived IAM).

Audited source: commit `4537a5a791fb25cb33197786bb0ab71d8dda275d` (2026-12-20).

Upstream re-check (2026-12-22): `master` is still `4537a5a791fb`; `RefreshFileVectors` and default `admin`/`123` paths unchanged. Unfixed — see [`evidence/upstream_status_20261222.txt`](evidence/upstream_status_20261222.txt).

> **Disclosure status: VULNCHECK PENDING CVE** — both findings submitted to VulnCheck on 2026-12-22 (OA-RAG-01 `631ac2a8-5d87-437a-ae59-29c3a4e9b835`, OA-AUTH-01 `c9b2753d-8128-404b-aa46-6e05f822c238`); VulnCheck validated both as CVE-eligible but requires a public upstream reference, satisfied 2026-12-24 via [the-open-agent/openagent#2519](https://github.com/the-open-agent/openagent/issues/2519) (OA-RAG-01) and [#2520](https://github.com/the-open-agent/openagent/issues/2520) (OA-AUTH-01). Vendor notice to `admin@openagentai.org` (2026-12-22 19:01 UTC) bounced; forwarded to maintainer `hsluoyz@gmail.com` on 2026-12-23. See `disclosure/contact-log.md`.

## Contents

- [Findings](#findings)
- [OA-RAG-01 — the primary finding](#oa-rag-01--the-primary-finding)
- [OA-AUTH-01 — default administrator credentials](#oa-auth-01--default-administrator-credentials)
- [Not a duplicate — what was verified](#not-a-duplicate--what-was-verified)
- [Verification summary (2026-12-22)](#verification-summary-2026-12-22)
- [Timeline](#timeline)
- [Reproduce](#reproduce)
- [Layout](#layout)
- [Rules](#rules)
- [License](#license)
- [Submission packages: OA-RAG-01](cve-submission/OA-RAG-01/README.md) · [OA-AUTH-01](cve-submission/OA-AUTH-01/README.md)
- [Disclosure contact log](disclosure/contact-log.md) · [Sent vendor notice](disclosure/sent/2026-12-22-vendor-notice-openagentai.eml)

## Findings

**Two claimed CVE candidates: OA-RAG-01 and OA-AUTH-01.**

| ID | Finding | Severity | CVSS 3.1 | Status |
|---|---|---|---|---|
| OA-RAG-01 | Store-admin arbitrary local file read / SSRF / KB poisoning via `/api/refresh-file-vectors` | High | 8.5 `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N` | Verified with real Casdoor; release binaries v2.94.3, v2.94.4, v2.95.1 + master |
| OA-AUTH-01 | Shipped default admin credentials `admin`/`123` accepted by remote `/api/signin` | Critical | 9.8 `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | Verified on release binaries v2.94.3, v2.94.4, v2.95.1 (fresh, restart, upgrade) + master |
| OA-AUTH-02 | No rate limiting / lockout on `/api/signin` | — | — | **Not claimed as a separate CVE**; supporting hardening note only |

## OA-RAG-01 — the primary finding

`POST /api/refresh-file-vectors` takes a full `File` record from the request body and passes it to `object.RefreshFileVectors`, which:

1. Loads a store using the **attacker-supplied** `owner`/`store` — no check that the caller owns or admins that store.
2. Deletes vectors for the named file (owner scope differs by version; see below).
3. Calls `AddVectorsForFile` → `txt.GetParsedTextFromUrl(file.Url, ...)`.

`GetParsedTextFromUrl` treats any non-`http` URL as a **local filesystem path** (`os.ReadFile` via `getTextFromPlain`), and fetches `http(s)` URLs with `util.DownloadFile` → `proxy.GetHttpClient` — the *trusted* HTTP client that lacks the `IsPublicIp`/`publicOnlyDialControl` SSRF checks used by `GetParsedTextFromUntrustedUrl`. The codebase ships the hardened path; this endpoint does not use it.

The parsed text is embedded and stored in a `Vector` row (`Text mediumtext`), then returned unfiltered by `GET /api/get-global-vectors` — which, like the refresh endpoint, is **not** in the store-admin Casbin deny list (`authz/authz.go` grants store-admin `*` allow minus an explicit deny list).

**Caller requirement:** any signed-in **store-admin** — Casdoor user type `chat-admin`, or user tag `教师`/`家长` (`util.IsStoreAdmin`, `util/permission.go`). Not a global admin.

**Affected versions:** v1.742.0 through v2.95.1 and master (`4537a5a`). The endpoint first appears in v1.742.0; `chat-admin` was already treated as admin from v1.732.3, so store-admins could reach the endpoint from v1.742.0. v1.741.0 has no such route. From v2.94.4, a separate store-admin Casbin role was added, but the vector endpoints were left out of its deny list. Release binaries v2.94.3, v2.94.4 and v2.95.1 were all verified vulnerable; older v1.x lines have no official binaries and were checked from source tags.

**Impact:**
- **Local file disclosure:** arbitrary local file read as the server process user. Demonstrated against a pre-existing controlled-deployment `app.conf` marker outside the storage root. In default deployments `conf/app.conf` also carries MySQL DSN credentials.
- **SSRF with response-body exfiltration:** requests to internal network addresses, with the parsed response stored in the vector text. Demonstrated against a separate Docker container on an isolated bridge IP (`172.30.0.10:19002`), not just loopback.
- **Cross-tenant knowledge-base poisoning:** attacker `built-in/teacher1` refreshed a file in `built-in/victim1`'s own store (`victim1/tenant-victim-store`) and the victim then retrieved attacker text (`POISONED_BY_TEACHER_7c3a91`).
- **Vector deletion:** on audited master `4537a5a`, the same call deleted the victim's original vector and replaced it (HTTP-proven). On release tags v2.94.3, v2.94.4 and v2.95.1, `DeleteVectorsByFile` filters by `store.Owner`, while vectors are stored with `owner=admin`; the original vector therefore remains, but poisoning insertion still succeeds. This nuance is reported per version.
- **Prerequisite:** the target store needs a working embedding + model provider; `AddVectorsForFile` returns early otherwise. Most RAG-enabled deployments qualify.

**CVSS:** researcher-assigned estimate 8.5 (`S:C`, `I:L`). An alternative unchanged-scope vector scores 7.1. After the cross-tenant poisoning proof, `I:H` (`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N`, 9.6) is arguable; `I:L` is kept conservatively because the modified rows are derived embeddings, the source file remains, and release tags do not delete the original vector. CNA may rescore; rationale is in `advisory.json` and `cve-submission/triager-objections.md`.

## OA-AUTH-01 — default administrator credentials

`object.InitUsers()` (`object/user.go`) creates `admin` / `123` at startup whenever local password sign-in is enabled — the default when no Casdoor issuer is configured. The shipped `conf/app.conf` has `issuer =` empty and `runmode = dev`; if a Casdoor `issuer` is set, `InitUsers()` returns early. `POST /api/signin` → `signinWithPassword` accepts the credentials **remotely**; the loopback restriction only gates the auto-login convenience path, not credential sign-in. Assumptions: fresh instance, default password not replaced, backend port reachable. Capture: `evidence/captures/oa-default-signin-config.txt`.

**Affected versions:** v1.778.0 through v2.95.1 and master. `InitUsers` creating `admin`/`123` first appears in v1.778.0 (2026-04-29); v1.777.3 has no such function. Official release binaries v2.94.3, v2.94.4 and v2.95.1 were tested: fresh install accepted `admin`/`123`, the bcrypt hash was unchanged after restart, and a v2.94.4 → v2.95.1 upgrade on the same SQLite DB kept the same hash and credentials working. The password is therefore **preserved** (not regenerated) across restarts and upgrades.

## Not a duplicate — what was verified

**Prior-art search (2026-12-21/22)**

- GitHub issues and pull requests searched for `refresh-file-vectors`, store-admin/file/vector terms — no existing report found for this endpoint or the missing ownership check.
- **CVE-2026-145833** is the only related published CVE found; it covers a separate SQLite fallback issue fixed by `362e20d` — different root cause, different code path.
- This is **not** the SSRF class already mitigated in the codebase: `util/ssrf.go` ships `IsPublicIp`/`publicOnlyDialControl`/`NewUntrustedHttpClient` and `txt.GetParsedTextFromUntrustedUrl`/`util.DownloadUntrustedFile` use them — the vulnerable path calls the trusted `GetParsedTextFromUrl`/`DownloadFile`.

## Verification summary (2026-12-22)

| Check | Result |
|---|---|
| Real Casdoor OAuth reproduction (`pocs/casdoor_reproduce.sh`) on audited master | ALL PASS |
| Real Casdoor OAuth reproduction on official release binaries v2.94.3, v2.94.4, v2.95.1 | ALL PASS (release binaries: poisoning verified; cross-tenant deletion does not occur, see nuance) |
| `teacher1` (`chat-admin`, `isAdmin=false`) denied on global-only `/api/get-global-sites` | PASS |
| Local file read: controlled-deployment `app.conf` marker exfiltrated | PASS |
| SSRF: separate isolated internal container at `172.30.0.10:19002` exfiltrated | PASS |
| Cross-tenant poisoning: `teacher1` modifies `victim1/tenant-victim-store`; victim retrieves poison | PASS |
| Cross-tenant deletion on master `4537a5a`: victim's original marker removed | PASS |
| Custom ports (`MOCK_PORT=19011`, `SSRF_PORT=19012`) | PASS |
| Local-signin harness (`pocs/e2e_reproduce.sh`, 15 assertions) | ALL PASS |
| Object-layer Go test (`pocs/refresh_file_vectors_test.go`) | PASS |
| OA-AUTH-01 on release binaries v2.94.3, v2.94.4, v2.95.1: fresh, restart, upgrade | PASS; hash unchanged |
| Evidence checksums (`evidence/SHA256SUMS.txt`) | PASS |

Captures: `evidence/captures/casdoor-real/` and `evidence/captures/release/`.

## Timeline

| Date (UTC) | Event | Evidence |
|---|---|---|
| 2026-12-20 | Source audit of `the-open-agent/openagent` at commit `4537a5a` | [`report_20261221_openagent.md`](cve-submission/report_20261221_openagent.md) |
| 2026-12-21 | Object-layer proof for OA-RAG-01 passed; research pack assembled | [`pocs/refresh_file_vectors_test.go`](pocs/refresh_file_vectors_test.go) |
| 2026-12-22 | Full local-signin E2E passed (15 assertions): `admin`/`123` sign-in, local file read, SSRF, vector poisoning | [`pocs/e2e_reproduce.sh`](pocs/e2e_reproduce.sh) |
| 2026-12-22 | Real Casdoor OAuth reproduction: store-admin `teacher1`, controlled config read, isolated SSRF container, cross-tenant poisoning + master deletion | [`pocs/casdoor_reproduce.sh`](pocs/casdoor_reproduce.sh) |
| 2026-12-22 | Official release binaries v2.94.3, v2.94.4, v2.95.1 tested and checked against publisher checksums | [`evidence/captures/release/release_provenance.txt`](evidence/captures/release/release_provenance.txt) |
| 2026-12-22 | Version ranges set from source tags: OA-RAG-01 from v1.742.0; OA-AUTH-01 from v1.778.0 | [`evidence/captures/release/version_boundary_source.txt`](evidence/captures/release/version_boundary_source.txt) |
| 2026-12-22 | OA-AUTH-02 dropped as an independent finding; two separate submission packages prepared | [`cve-submission/README.md`](cve-submission/README.md) |
| 2026-12-22 | Research pack published publicly at https://github.com/Teycir/openagent-cve | this repository |
| 2026-12-22 19:01 | Vendor notice sent from `teycir@protonmail.com` to `admin@openagentai.org`; awaiting acknowledgement | [`disclosure/sent/2026-12-22-vendor-notice-openagentai.eml`](disclosure/sent/2026-12-22-vendor-notice-openagentai.eml) |
| 2026-12-22 | OA-RAG-01 submitted to VulnCheck; submission ID `631ac2a8-5d87-437a-ae59-29c3a4e9b835` | VulnCheck submission |
| 2026-12-22 | OA-AUTH-01 submitted to VulnCheck; submission ID `c9b2753d-8128-404b-aa46-6e05f822c238` | VulnCheck submission |
| 2026-12-23 | Vendor notice to `admin@openagentai.org` bounced — mailbox inaccessible. Follow-up issue opened: [the-open-agent/openagent#2517](https://github.com/the-open-agent/openagent/issues/2517) | [`disclosure/contact-log.md`](disclosure/contact-log.md) |
| 2026-12-23 09:46 | Report forwarded to maintainer `hsluoyz@gmail.com` (Yang Luo) after the bounce | [`disclosure/sent/2026-12-23-vendor-notice-hsluoyz.eml`](disclosure/sent/2026-12-23-vendor-notice-hsluoyz.eml) |
| 2026-12-24 | VulnCheck replied on both submissions: findings validated as CVE-eligible, but a public reference on the upstream repo is required (SECURITY.md contact bounces, no private vulnerability reporting) | VulnCheck threads `631ac2a8`, `c9b2753d` |
| 2026-12-24 | Public reference issues opened: [the-open-agent/openagent#2519](https://github.com/the-open-agent/openagent/issues/2519) (OA-RAG-01) and [#2520](https://github.com/the-open-agent/openagent/issues/2520) (OA-AUTH-01); links sent back to VulnCheck | [`disclosure/contact-log.md`](disclosure/contact-log.md) |

See [`disclosure/contact-log.md`](disclosure/contact-log.md) for vendor response tracking.

## Reproduce

See `REPRODUCE.md`. Quick version:

```bash
./pocs/casdoor_reproduce.sh          # real Casdoor, audited checkout (docker, Go, python3, curl, jq)
./pocs/e2e_reproduce.sh              # local-signin harness, 15 assertions
./pocs/signin_default_admin.sh http://TARGET:14000   # OA-AUTH-01 against a running fresh instance
```

Release checks:

```bash
./pocs/verify_release_binaries.sh /tmp/oa-release-bin   # download + check publisher checksums
OA_BIN=/tmp/oa-release-bin/openagent_2.95.1 WORK=/tmp/oa-rel EXPECT_DELETE=0 ./pocs/casdoor_reproduce.sh
./pocs/release_auth_verify.sh /tmp/oa-release-bin/openagent_2.94.4 /tmp/oa-auth
```

## Layout

| Path | Contents |
|---|---|
| `advisory.json` | Machine-readable facts |
| `AGENTS.md` | Agent entry point |
| `PRIORITY.md` | Authorship / first-disclosure record |
| `REPRODUCE.md` | Step-by-step reproduction |
| `cve-submission/` | Two submission packages (`OA-RAG-01/`, `OA-AUTH-01/`), advisory draft, self-review |
| `pocs/` | Proof-of-concept scripts (authorised use only) |
| `evidence/` | Source excerpts and captured proof (`SHA256SUMS.txt`); release provenance in `evidence/captures/release/` |
| `disclosure/` | Vendor contact log and sent message copy (`sent/2026-12-22-vendor-notice-openagentai.eml`) |

## Rules

- PoCs are for authorised testing of systems you own or have permission to test.
- CVSS scores are researcher-assigned estimates pending CNA review.
- Do not edit files covered by `evidence/SHA256SUMS.txt`.

## License

This research pack is licensed under the [MIT License](LICENSE).
