# Leftover-access hunt after a patch

These queries assume a **live identity feed** is already in the SIEM. Rampart does not collect that feed. Deploy the four identity Sigma rules in audit mode, then run this hunt for the incident window, including after the vulnerable service is patched.

A clean host is not a clean tenant. Hunt new admin, MFA reset, token replay, and API-key creation. Join hits to account, session, device, and MFA records. Country and source IP stay in the result for a later lawful request. They are not the verdict. This hunt does not locate an attacker.

Patch time below is `2026-12-20T00:00:00Z`. Replace it with the incident patch timestamp.

The field names match `integrations/siem_export.py`.

## Sigma rules

| Signal | Rule |
|---|---|
| New admin | [`../sigma/identity-new-admin.yml`](../sigma/identity-new-admin.yml) |
| MFA reset | [`../sigma/identity-mfa-reset.yml`](../sigma/identity-mfa-reset.yml) |
| Token replay | [`../sigma/identity-token-replay.yml`](../sigma/identity-token-replay.yml) |
| API-key creation | [`../sigma/identity-api-key-creation.yml`](../sigma/identity-api-key-creation.yml) |

Fixtures: [`../../testing/fixtures/identity/`](../../testing/fixtures/identity/).

## Hunt queries

| Profile | Query |
|---|---|
| ecs | `event.action` is one of `admin_created`, `privileged_role_assigned`, `mfa_reset`, `mfa_method_removed`, `mfa_method_registered`, `mfa_challenge_bypassed`, `token_replay`, `api_key_created`, `admin_api_key_created`, or (`event.action` is `token_use` and `rampart.token.revoked` is `true` and `rampart.token.accepted` is `true`). Keep events at or after the patch time. Project `user.name`, `user.target.name`, `session.id`, `device.id`, `rampart.token.fingerprint`, `rampart.api_key.fingerprint`, `source.ip`, `source.geo.country_iso_code`. |
| sysmon | Identity feed fields stay unmapped: `EventType`, `ActorUser`, `TargetUser`, `TargetRole`, `TokenRevoked`, `TokenAccepted`, `TokenFingerprint`, `ApiKeyFingerprint`, `SessionId`, `DeviceId`, `SourceIP`, `Country`. Same EventType set as the Sigma rules. Filter `@timestamp` at or after the patch time. |
| splunk | `action IN (admin_created, privileged_role_assigned, mfa_reset, mfa_method_removed, mfa_method_registered, mfa_challenge_bypassed, token_replay, api_key_created, admin_api_key_created) OR (action=token_use AND token_revoked=true AND token_accepted=true)`. `earliest` = patch time. Table `user`, `dest_user`, `session_id`, `device_id`, `token_fingerprint`, `api_key_fingerprint`, `src_ip`, `src_country`. |
| kql | `IdentityEventType in ("admin_created", "privileged_role_assigned", "mfa_reset", "mfa_method_removed", "mfa_method_registered", "mfa_challenge_bypassed", "token_replay", "api_key_created", "admin_api_key_created") or (IdentityEventType == "token_use" and TokenRevoked == true and TokenAccepted == true)`. `TimeGenerated` at or after the patch time. Project `AccountName`, `TargetAccount`, `SessionId`, `DeviceId`, `TokenFingerprint`, `ApiKeyFingerprint`, `IPAddress`, `Country`. |
| wazuh | `data.identity.eventType` in the same EventType set, or `token_use` with `data.identity.tokenRevoked` and `data.identity.tokenAccepted` both true. Filter `timestamp` at or after the patch time. |

## How to use a hit

1. Record the hit on the persistence inventory with fingerprints only.
2. Require a second independent artefact (session, device, MFA change, or still-accepted credential) before treating the hit as corroborated leftover access.
3. Copy preserved `source.ip` / `Country` into the evidence pack. Do not treat them as identity.
4. Keep rebuild blocked until the playbook artefacts exist.

Allowlist approved change tickets. Do not allowlist by country, city, or a familiar source IP.
