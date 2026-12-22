# Vendor notice draft — NOT SENT

**To:** admin@openagentai.org (per upstream SECURITY.md)
**From:** teycir (https://github.com/Teycir)
**Subject:** Security report: openagent store-admin LFR/SSRF/tenant poisoning (OA-RAG-01) and shipped admin/123 (OA-AUTH-01)

Hello,

I am reporting two security issues in the-open-agent/openagent, found at commit
4537a5a791fb25cb33197786bb0ab71d8dda275d. I have not shared them publicly or
requested a CVE yet.

1. OA-RAG-01 (High, CVSS estimated 8.5): any signed-in store-admin can call
   POST /api/refresh-file-vectors with an attacker-controlled File record.
   The endpoint has no ownership check. The url field is read as a local file
   path or fetched with the trusted HTTP client, so it gives arbitrary local
   file read and SSRF with response exfiltration. Parsed text is stored as a
   vector and returned by GET /api/get-global-vectors. The caller can also
   insert attacker text into another tenant's knowledge base. On master the
   call also deletes the victim's original vector; on release tags v2.94.3,
   v2.94.4 and v2.95.1 deletion is owner-scoped and the original vector stays
   while the poisoned vector is added. Affected versions: v1.742.0 through
   v2.95.1 and master. Release binaries v2.94.3/v2.94.4/v2.95.1 were verified.

2. OA-AUTH-01 (Critical, CVSS estimated 9.8): InitUsers() creates user admin
   with password 123 whenever no Casdoor issuer is configured. The shipped
   conf/app.conf has issuer empty, so this is the default local-signin setup.
   POST /api/signin accepts admin/123 remotely. The password is preserved
   across restart and across a v2.94.4 -> v2.95.1 upgrade. Affected versions:
   v1.778.0 through v2.95.1 and master. Release binaries v2.94.3/v2.94.4/v2.95.1
   were verified.

Reproduction scripts and captured evidence are ready. I can send the full
report and package for each finding separately. Please tell me the best
channel and whether you want coordinated disclosure dates.

Regards,
teycir
https://github.com/Teycir
