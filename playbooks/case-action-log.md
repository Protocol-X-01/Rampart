# Case-action log

Human record for one incident. Append only. Do not rewrite an earlier row. Hash each collected artefact at collection time. This sheet is the playbook's recorded-action form. It is not a tamper-evident case store by itself. Copy each completed row onto the case record before rebuild.

Incident ID: _______________  
Opened (UTC): _______________  
Incident lead: _______________

## Required actions

| Seq | Action | Actor | UTC time | Hosts / accounts | Artefact SHA-256 | Case-record event hash | Notes |
|---|---|---|---|---|---|---|---|
| 1 | Preserve-before-clean |  |  |  |  |  | Snapshots and logs collected and hashed before any cleanup, wipe, reimage, or destructive reset. |
| 2 | Persistence inventory |  |  |  |  |  | Leftover admin keys, rogue privileged accounts, tokens still accepted after revocation, credentials still accepted after deletion. Fingerprints only. |
| 3 | Identity review |  |  |  |  |  | Account, token, session, device, and MFA joined. Two independent artefact kinds required. Country and source IP preserved, not used as the verdict. |
| 4 | Evidence pack |  |  |  |  |  | Fingerprints, session and device IDs, preserved network fields. No raw secrets. |
| 5 | Case record verified |  |  |  |  |  | Hash chain verifies. Rebuild stays blocked until this row is complete. |
| 6 | Rebuild authorized |  |  |  |  |  | Named human authorizes rebuild only after rows 1–5. |
| 7 | Lawful referral handed off |  |  |  |  |  | Optional. Named human owner. See `lawful-referral.md`. |

## Preserve-before-clean detail

Complete this block as part of row 1. Cleanup that starts with this block empty is a case defect.

| Item | Collected? | Collector | UTC time | SHA-256 | Storage location |
|---|---|---|---|---|---|
| Host snapshot / memory (if isolated, not powered off) |  |  |  |  |  |
| EDR telemetry export |  |  |  |  |  |
| Identity audit export |  |  |  |  |  |
| DNS / proxy / VPN / NetFlow |  |  |  |  |  |
| Cloud audit (admin, MFA, token, API key) |  |  |  |  |  |
| Backup / restore logs |  |  |  |  |  |

This log does not locate an attacker. Some evading attackers will remain unlocated.
