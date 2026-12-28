# Lawful referral package

Human-owned handoff after preservation, reconstruction, and counsel review. The playbook already says to call law enforcement. This package is the case a responder can hand over: a preserved evidence index, provider-request fields, and a named human owner.

This package does not locate an attacker. A fingerprint, source IP, country, decoy hit, or single observed hop is not a person, crew, or physical location. Relay and residential-proxy use can make those signals fail. Some evading attackers will remain unlocated. Do not claim that this package locates every evading attacker.

Nothing in this package is submitted automatically. Legal counsel decides whether a referral or a provider request is lawful and timely. The incident lead does not send provider requests without that decision.

## 1. Preconditions

Assemble the package only after the playbook rebuild gates:

- Preserve-before-clean is recorded on `case-action-log.md`.
- Persistence inventory, identity review, evidence pack, and tamper-evident case record exist and are indexed.
- Case-record verification succeeded. A rewritten timeline is not handed over as authentic.
- Raw secrets are absent. Keys and tokens appear as fingerprints only.

## 2. Preserved evidence index

Fill one row per artefact. Work from copies. Keep original bytes and hashes.

| Artefact ID | Kind | Collected (UTC) | Collector | SHA-256 | Storage | Case-record event hash | Related account / session / device | Notes |
|---|---|---|---|---|---|---|---|---|
|  | host-snapshot |  |  |  |  |  |  |  |
|  | identity-audit |  |  |  |  |  |  |  |
|  | persistence-inventory |  |  |  |  |  |  |  |
|  | identity-review |  |  |  |  |  |  |  |
|  | evidence-pack |  |  |  |  |  |  |  |
|  | case-record |  |  |  |  |  |  | Root hash of the verified chain |
|  | network-preserve |  |  |  |  |  |  | Source IP and country stored as preserved fields |

Template CSV: [`evidence-index-template.csv`](evidence-index-template.csv).

Index fields that must be present when known:

- Account ID, token ID, session ID, device ID, MFA method ID
- Key or token fingerprint (never the secret)
- Event timestamps in UTC
- Preserved source IP and country, marked as preserved fields
- SHA-256 of each collected export
- Case-record root hash

## 3. Provider-request fields

Counsel uses these fields when a lawful request to an identity provider, cloud host, VPN, email, DNS, or network provider is warranted. Fill only what the preserved record supports. Leave a field blank rather than invent a value.

| Field | Value |
|---|---|
| Requesting organization |  |
| Named human requester |  |
| Legal counsel |  |
| Lawful authority / reference |  |
| Case ID |  |
| Incident window (UTC start / end) |  |
| Provider name and tenant / account ID |  |
| Subject account IDs |  |
| Session IDs |  |
| Device IDs |  |
| Token or key fingerprints |  |
| MFA-change timestamps |  |
| API-key creation timestamps |  |
| Preserved source IP values |  |
| Preserved country values |  |
| Requested records | Auth logs, account creation, privilege grants, MFA resets, token issuance and revocation, API-key creation, admin actions |
| Retention-hold request |  |
| Evidence hashes attached |  |
| Contact for follow-up |  |

A provider response can add records. It does not by itself identify the person behind a relay.

## 4. Human-owned handoff

| Role | Name | Decision | UTC time |
|---|---|---|---|
| Incident lead |  | Package complete / incomplete |  |
| Legal counsel |  | Referral authorized / deferred / declined |  |
| Executive owner |  | Informed |  |
| Law enforcement or CERT contact |  | Received / not contacted |  |

Handoff contents:

1. Completed evidence index and hashes
2. Verified case-record root hash
3. Persistence inventory and identity review summaries
4. Evidence pack (fingerprints and preserved network fields only)
5. Provider-request field sheet, if counsel authorized a request
6. This limit statement, unedited: **This package does not locate every evading attacker.**

The receiving party owns investigative follow-up. Rampart does not run that investigation, scan a third-party target, or treat a returned IP or country as a location.

## 5. What this package is not

- Not a live collector and not a continuous identity watch
- Not an infrastructure pivot across rebuilt relay networks
- Not a claim that every evading attacker can be located
- Not authorization to contact a provider or law enforcement without counsel
