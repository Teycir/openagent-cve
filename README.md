# openagent-cve

Security research against **[the-open-agent/openagent](https://github.com/the-open-agent/openagent)** — an open-source AI agent / RAG platform (Go/Beego backend on port 14000, React frontend, Casdoor-derived IAM).

Audited source: commit `4537a5a791fb25cb33197786bb0ab71d8dda275d` (2026-12-20).

> **Disclosure status: NOT SENT.** No vendor contact, CNA submission, or CVE request has been made yet. See `disclosure/contact-log.md`.

## Findings

| ID | Finding | Severity | CVSS 3.1 | Status |
|---|---|---|---|---|
| OA-RAG-01 | Store-admin arbitrary local file read / SSRF / KB poisoning via `/api/refresh-file-vectors` | High | 8.5 `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N` | Verified E2E over HTTP 2026-12-22 |
| OA-AUTH-01 | Shipped default admin credentials `admin`/`123` accepted by remote `/api/signin` | Critical | 9.8 `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | Verified E2E 2026-12-22 |
| OA-AUTH-02 | No rate limiting / lockout / login audit on `/api/signin` | Medium | 5.3 `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | Source-verified |

## OA-RAG-01 — the primary finding

`POST /api/refresh-file-vectors` takes a full `File` record from the request body and passes it to `object.RefreshFileVectors`, which:

1. Loads a store using the **attacker-supplied** `owner`/`store` — no check that the caller owns or admins that store.
2. **Deletes** all existing vectors for the named file in that store.
3. Calls `AddVectorsForFile` → `txt.GetParsedTextFromUrl(file.Url, ...)`.

`GetParsedTextFromUrl` treats any non-`http` URL as a **local filesystem path** (`os.ReadFile` via `getTextFromPlain`), and fetches `http(s)` URLs with `util.DownloadFile` → `proxy.GetHttpClient` — the *trusted* HTTP client that lacks the `IsPublicIp`/`publicOnlyDialControl` SSRF checks used by `GetParsedTextFromUntrustedUrl`. (The codebase clearly knows the untrusted path exists — this endpoint just doesn't use it.)

The parsed text is embedded and stored in a `Vector` row (`Text mediumtext`), then returned unfiltered by `GET /api/get-global-vectors` — which, like the refresh endpoint, is **not** in the store-admin Casbin deny list (`authz/authz.go` grants store-admin `*` allow minus an explicit deny list).

**Caller requirement:** any signed-in **store-admin** — Casdoor user type `chat-admin`, or user tag `教师`/`家长` (`util.IsStoreAdmin`, `util/permission.go:47`). Not a global admin.

**Impact:**
- Arbitrary local file read on the server — `conf/app.conf` ships `root:123456` MySQL DSN credentials; `/etc/passwd`, `/proc/self/environ`, SSH keys, etc. Contents exfiltrate through the vector `text` field.
- SSRF to internal addresses **with response-body exfiltration** (parsed document text lands in the vector).
- Integrity: deletes existing vectors for any file in any store; inserts attacker-chosen text → RAG knowledge-base poisoning.

**Prerequisite:** the target store needs a working embedding + model provider, otherwise `AddVectorsForFile` returns early.

## OA-AUTH-01 / OA-AUTH-02 — auth findings

- `object.InitUsers()` (`object/user.go:235`) creates `admin` / `123` at startup whenever local password sign-in is enabled — the default when no Casdoor issuer is configured. `POST /api/signin` → `signinWithPassword` accepts it **remotely**; the loopback restriction only gates the auto-login convenience path, not credential sign-in.
- `signinWithPassword` has no rate limiting, lockout, or login auditing — online brute force is unrestricted.

## Not a duplicate — what we verified

Before packaging, the finding was checked against prior art and the codebase's own security controls:

**Prior-art search (2026-12-21/22)**

- GitHub issues and pull requests searched for `refresh-file-vectors`, store-admin/file/vector terms — **no existing report** for this endpoint or the missing ownership check.
- **CVE-2026-145833** is the only related published CVE found; it covers a *separate* SQLite fallback issue fixed by `362e20d` — different root cause, different code path.
- This is **not** the SSRF class already mitigated in the codebase: `util/ssrf.go` ships `IsPublicIp`/`publicOnlyDialControl`/`NewUntrustedHttpClient` and `txt.GetParsedTextFromUntrustedUrl`/`util.DownloadUntrustedFile` use them — the vulnerable path simply calls the *trusted* `GetParsedTextFromUrl`/`DownloadFile` instead. The fix exists upstream; this endpoint bypasses it.

**What was executed to prove it (2026-12-22, commit `4537a5a`)**

| Check | Result |
|---|---|
| Full HTTP E2E on a fresh instance (`pocs/e2e_reproduce.sh`, 15 assertions) | ALL PASS |
| `admin`/`123` remote signin (OA-AUTH-01) | session issued |
| Unauthenticated `refresh-file-vectors` | denied (`requires admin privilege`) |
| Store-admin session (`chat-admin`, `IsAdmin=false`, forged via `pocs/forge_storeadmin_session.go`) | denied on global-only `/api/get-global-sites` (role proven), **allowed** on the vulnerable endpoints, secret file + SSRF response exfiltrated |
| Regular-user session (`normal-user`) | denied |
| Local file read (`file.url` = filesystem path) | `OA_E2E_SECRET_MARKER_9f3e7c` returned in `Vector.Text` via `/api/get-global-vectors` |
| SSRF (`file.url` = `http://127.0.0.1:<mock>/...`) | mock response body returned in `Vector.Text` |
| Integrity | re-refresh deletes + re-inserts vectors (no duplication) |
| Object-layer Go test (`pocs/refresh_file_vectors_test.go`) | PASS — `LOCAL_FILE_SECRET_12345` read into stored vector |

**Why the trust boundary is real:** store-admin is a *delegated* role — teachers/parents (`教师`/`家长` tags) or `chat-admin` users who administer their own stores, explicitly denied global endpoints in `authz/authz.go`. The bug lets that role read arbitrary server files and reach internal network services — far outside its intended scope.

## Reproduce

See `REPRODUCE.md`. Quick version:

```bash
# 1. Sign in as a store-admin (chat-admin type or 教师/家长 tag), keep the session cookie.
# 2. Trigger the file read:
curl -b cookies.txt -X POST http://TARGET:14000/api/refresh-file-vectors \
  -H 'Content-Type: application/json' \
  -d '{"owner":"admin","store":"store-built-in","name":"probe.md","url":"conf/app.conf"}'
# 3. Exfiltrate the parsed text:
curl -b cookies.txt http://TARGET:14000/api/get-global-vectors
# SSRF variant: "url":"http://169.254.169.254/latest/meta-data/" (or any internal host)
```

**Verified end-to-end over real HTTP on 2026-12-22** (`pocs/e2e_reproduce.sh`, one command, 15 assertions): fresh SQLite instance → `admin`/`123` signin → mock providers → local-file read (`OA_E2E_SECRET_MARKER_9f3e7c`) and SSRF (`ssrf-marker-SSRF_OK_123`) both exfiltrated via `/api/get-global-vectors`. **Role boundary verified**: a forged store-admin session (`chat-admin`, `IsAdmin=false` — confirmed denied on global-only endpoints) successfully exploits the bug, while a regular `normal-user` session is denied. The forger (`pocs/forge_storeadmin_session.go`) writes a Beego file-provider session simulating what Casdoor SSO issues — it requires local session-dir write access and is a test harness, not a vuln. Captures: `evidence/captures/oa-e2e-http.txt`, `oa-e2e-script-output.txt`. Object-layer Go test also passes.

## Layout

| Path | Contents |
|---|---|
| `advisory.json` | Machine-readable facts |
| `AGENTS.md` | Agent entry point |
| `PRIORITY.md` | Authorship / first-disclosure record |
| `REPRODUCE.md` | Step-by-step reproduction |
| `cve-submission/` | Vendor/CNA report, advisory draft, `triager-objections.md` (self-review) |
| `pocs/` | Proof-of-concept scripts (authorised use only) |
| `evidence/` | Source excerpts and captured proof (`SHA256SUMS.txt`) |
| `disclosure/` | Vendor contact log |

## Rules

- PoCs are for authorised testing of systems you own or have permission to test.
- CVSS scores are researcher-assigned estimates pending CNA review.
- Do not edit files covered by `evidence/SHA256SUMS.txt`.
