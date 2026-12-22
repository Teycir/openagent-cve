# Vendor notice — SENT 2026-12-22 19:01 UTC

Sent copy: [`disclosure/sent/2026-12-22-vendor-notice-openagentai.eml`](../sent/2026-12-22-vendor-notice-openagentai.eml). This file is the pre-send draft text.

**To:** admin@openagentai.org
**Subject:** Security report: openagent OA-RAG-01 (store-admin LFR/SSRF/KB poisoning) and OA-AUTH-01 (default admin/123)

Hello openagent maintainers,

I am reporting two security issues in the-open-agent/openagent, found at commit 4537a5a791fb25cb33197786bb0ab71d8dda275d. The full report, proof-of-concept scripts, and captured evidence are public here:

https://github.com/Teycir/openagent-cve

1. OA-RAG-01 (High, CVSS 3.1 estimated 8.5, CWE-22/CWE-73/CWE-918/CWE-862)
   POST /api/refresh-file-vectors accepts a File record from the request body with no ownership check. Any signed-in store-admin can:
   - read local files outside the storage root,
   - make server-side requests to internal services and read the response,
   - insert attacker text into another tenant's knowledge base.
   On master 4537a5a the same call also deletes the victim's original vector. On release tags v2.94.3, v2.94.4, and v2.95.1, deletion is owner-scoped and the original vector stays, but poisoning still works. Affected versions: v1.742.0 through v2.95.1 and master.
   Full package: https://github.com/Teycir/openagent-cve/tree/master/cve-submission/OA-RAG-01

2. OA-AUTH-01 (Critical, CVSS 3.1 estimated 9.8, CWE-798/CWE-1392)
   InitUsers() creates user admin with password 123 when no Casdoor issuer is configured. The shipped conf/app.conf has issuer empty, so this is the default local-signin setup. POST /api/signin accepts admin/123 remotely. The password stays the same after restart and after a v2.94.4 to v2.95.1 upgrade. Affected versions: v1.778.0 through v2.95.1 and master.
   Full package: https://github.com/Teycir/openagent-cve/tree/master/cve-submission/OA-AUTH-01

I verified both issues on the official Linux x86_64 release binaries v2.94.3, v2.94.4, and v2.95.1, checked against your published checksum files.

Please confirm receipt and tell me if you plan a fix or a security advisory. I am happy to provide more details or coordinate disclosure dates.

Regards,
teycir
https://github.com/Teycir
