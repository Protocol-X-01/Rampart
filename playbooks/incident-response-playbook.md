# Incident Response Playbook — Ransomware / Extortion

Pre-agree this before an incident. WSJ (Dec 2026) reports IR firms turning clients away during surges — a retainer you already hold beats a queue you're in.

This playbook is a human procedure. It does not collect live tenant telemetry, write a case chain by itself, or locate an attacker. A fingerprint, source IP, or country is a preserved field for a later lawful request. It is not a location verdict. Some evading attackers will remain unlocated even when every step below is followed.

## 0. Pre-staged (do now)

- [ ] Retainers signed: incident-response firm, legal counsel experienced in breach/extortion, cyber negotiator, communications support. Phone numbers in the offline call tree (`degraded-operations.md`).
- [ ] Cyber-insurance policy reviewed: MFA/EDR/backup warranties, exclusions, notification deadlines, approved-vendor requirements. Calendar the renewal review.
- [ ] Break-glass admin accounts vaulted and tested; token/session revocation procedure documented.
- [ ] Law-enforcement contacts known (local FBI field office / national CERT equivalent). Named human owner for any later referral (`lawful-referral.md`).
- [ ] Case-action log ready (`case-action-log.md`). Preserve-before-clean is a recorded action on that log, with actor, time, and artefact hashes.

## 1. Contain (first hour)

1. Isolate affected hosts via EDR network containment — don't power off (preserve memory/evidence).
2. Disable compromised accounts; revoke sessions, refresh tokens, API keys, certificates. Record each revocation on the case-action log. A later inventory still checks whether a revoked token or deleted credential remains accepted.
3. Block identified C2/exfiltration domains/IPs at proxy, DNS (RPZ), and firewall. Treat those addresses as preserved observations, not as the identity of the operator.
4. **Preserve-before-clean (recorded action).** Before any cleanup, wipe, reimage, or password-reset wave that would destroy host or identity state: snapshot affected VMs, collect available logs (EDR, DNS, proxy, NetFlow, VPN, backup, identity audit), and hash each collected artefact. Write the action on `case-action-log.md` with actor, UTC time, hosts, accounts, and SHA-256 values. Cleanup that starts before this record is a case defect.
5. Alert: executive owner + legal + insurer per policy notification terms. Start a timed decision log.

## 2. Preserve & scope

- Centralize the collected logs with integrity protection. Record scope: hosts, accounts, data accessed/exfiltrated. Hash-on-collect. Keep the original bytes; work from copies.
- Open or continue the tamper-evident case record. Each later forensic action appends an event. Verification must fail if an event is altered. This playbook names the record; it does not ship the case store.
- Determine entry vector using the audit checklist patterns (edge CVE? valid credentials? phishing?) — fix the vector before rebuilding. A patched hole is not proof the tenant is clean.
- Engage negotiator/legal before any attacker contact. **Never pay without counsel** — payment guarantees neither decryption nor deletion, and may have legal/sanctions implications.

## 3. Reconstruct leftover access (required before rebuild)

Do not rebuild, reimage, or declare the tenant clean until all four artefacts below exist and are indexed on the case record. Missing any one of them stops eradication.

1. **Persistence inventory.** After the patch (and after containment revocations), inventory leftover administrator API keys, rogue privileged accounts, tokens still accepted after revocation, and credentials still accepted after deletion. Record key and token fingerprints, not raw secrets. Hunt the live identity feed with the leftover-access rules and queries in `../detections/sigma/` and `../detections/siem/leftover-access-hunt.md`. Those rules assume a live identity feed. This pack does not provide that feed.
2. **Identity review.** Join account, token, session, device, and MFA records for the incident window. Require two independent artefact kinds before treating a finding as corroborated. Country and source IP stay on the record for a later lawful request. A same-city or same-country sign-in is not a clean verdict. An unusual country alone is not a finding.
3. **Evidence pack.** Package fingerprints of keys and tokens, session and device IDs, MFA-change records, and preserved network fields. Store no raw secrets. Index every item on the evidence index used by `lawful-referral.md`.
4. **Tamper-evident case record.** Confirm the case chain verifies, including the preserve-before-clean action, the inventory, the identity review, and the evidence pack. A case copy that can be rewritten is not a forensic record.

Hunt leftover access after a patch even when the vulnerable service is already updated: new admin, MFA reset, token replay, and API-key creation. Use the detection pack (`../detections/`) across the fleet for the same TTPs before reconnecting anything.

## 4. Eradicate

Start this section only after section 3 artefacts are present and the case record verifies.

- Rebuild from known-good gold images; do not "clean" production hosts.
- If a domain controller is in scope: assume all privileged credentials compromised — reset KRBTGT twice, rotate every privileged secret, reissue certificates, force password changes.
- Re-run the persistence inventory after rotation. A rebuilt host with a leftover tenant admin, API key, or still-accepted token is not eradicated.

## 5. Recover

- Restore in dependency order from **immutable** backups: identity/DNS → core servers → user data. Verify a sample clean before each wave.
- Run degraded operations (`degraded-operations.md`) until normal service resumes.
- Post-incident review within 2 weeks: timeline, detection gaps, leftover-access findings, audit-checklist updates, insurance lessons.
- If counsel decides a referral is warranted, assemble the lawful referral package (`lawful-referral.md`). A named human owns the handoff. The package does not locate every evading attacker.

## Comms templates (pre-draft)

Board/executives (impact + decisions needed) · staff (what to stop/start doing) · customers/regulators (facts, no speculation) · vendors (dependency status). One spokesperson, one update cadence.
