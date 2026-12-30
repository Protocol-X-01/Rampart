# Rampart

![Rampart](assets/rampart-hero.jpg)

![A wall raises the alarm when the canary file is touched.](assets/rampart-wall.jpg)

The wall is the company. A touch on the canary file raises the alarm before encryption or theft gets through. Touching `BASTION-CANARY-DO-NOT-ENCRYPT.txt` is that trip. Other planted values belong to the edge and the locked record. Ordinary files are not part of the field.

**Rampart** is the public name of this work. It was published as BASTION. The GitHub repository is now Rampart. Detection-rule identifiers and the canary filename `BASTION-CANARY-DO-NOT-ENCRYPT.txt` are unchanged.

**Rampart** is a layered ransomware-defense project: a full architecture blueprint plus a deployable detection pack, audit tooling, and response playbooks — designed to stop both encryption ("paralysis") and theft ("exfiltration"), and to recover in hours.

Built from public threat intel (CISA advisories, MITRE ATT&CK, published malware analysis, exploited-CVE history). Live malware was used carefully during research, it has been removed, and it is not in the repos or on this machine now. Published tests are behavioral fixtures, and the detections target behavior.

> Honest premise: no shield is absolute. Rampart assumes any single layer can fail and engineers the next layer to catch it.

## Download

GitHub Releases include archives for Linux amd64, Linux arm64, Windows amd64, macOS arm64, and macOS amd64. Each archive contains `rampart-verify`, `rampart-probe`, `rampart-siem`, and `rampart-mock`, plus the detection pack those tools read.

https://github.com/Protocol-X-01/Rampart/releases

## Quickstart (install and verify)

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python3 testing/verify_detections.py
python3 testing/verify_forensics.py
python3 integrations/env_probe.py
python3 integrations/siem_export.py --profile ecs > rampart-ecs-rules.json
python3 testing/mock_attack.py --scenario full
```

## What's inside

| Component | Path | Purpose |
|---|---|---|
| Blueprint | [`BLUEPRINT.md`](BLUEPRINT.md) | Full architecture: identity, edge, endpoint, segmentation & egress (anti-exfiltration core), immutable backups, detection, recovery, MIRAGE fit, and current-threat-climate notes (WSJ, Dec 2026) |
| Detection pack | [`detections/`](detections/) | 17 Sigma rules (T1490, T1486, T1003.001, T1071, T1071.004, T1021, T1562, T1567, T1489, T1105, T1218, plus leftover-access identity rules for new admin, MFA reset, token replay, and API-key creation), YARA hunt rules, and Suricata C2/exfiltration rules — deploy in audit mode and tune allowlists before enforcing. Identity rules assume a live identity feed. |
| Audit | [`audit/`](audit/) | CVE & attack-history checklist (CISA KEV ransomware-flagged first) + asset inventory template (CSV) |
| Playbooks | [`playbooks/`](playbooks/) | Incident response (contain → preserve-before-clean → leftover-access reconstruction → eradicate → recover), case-action log, lawful referral package, and degraded operations (manual payroll/payments, offline call tree, insurance/vendor/retainer checks). Rebuild waits for a persistence inventory, identity review, evidence pack, and tamper-evident case record. The referral package does not locate every evading attacker. |
| MIRAGE integration | [`mirage-integration.md`](mirage-integration.md) | How the separate MIRAGE deception gateway (edge scoring → Labyrinth decoy) plugs in; signal mapping and shadow→enforce pilot gates |
| Enterprise layer | [`enterprise/`](enterprise/) | Governance & RACI, framework control mapping (CIS/NIST/ISO), metrics with red/amber/green thresholds & maturity model, phased implementation roadmap with acceptance gates, vendor/insurance contract requirements, tabletop exercise script, risk-register template |
| Mock attack test | [`testing/mock_attack.py`](testing/mock_attack.py) | Benign ransomware-behavior simulator (dummy files, loopback sink, synthetic telemetry; this simulator uses no malware) with three scenarios: `full` (all 7 detections must fire), `benign` (false-positive control — zero alerts), `slow` (low-and-slow under thresholds — documents detection limits). `python3 testing/mock_attack.py --scenario full\|benign\|slow` |
| SIEM & env adapter | [`integrations/`](integrations/) | Host telemetry probe (`env_probe.py`) and universal `pySigma` compiler (`siem_export.py`) targeting ECS, Sysmon, Splunk, KQL, and Wazuh |
| Engine verification | [`testing/verify_detections.py`](testing/verify_detections.py) | Compiles all 17 Sigma rules across 5 SIEM profiles, validates positive/negative fixtures (including leftover-access identity fixtures), compiles YARA with `yara-python`, and checks Suricata syntax/SIDs |
| Forensic verification | [`testing/verify_forensics.py`](testing/verify_forensics.py) | Checks playbook rebuild gates, preserve-before-clean as a recorded action, leftover-access hunt content, and the lawful referral package limits |

## Core principles

1. **Egress is the extortion kill-switch.** Default-deny server egress, controlled DNS (no unknown DoH/Tor), upload anomaly alerting. If C2 and stolen data can't leave, gangs lose leverage.
2. **Make paralysis pointless.** 3-2-1-1-0 immutable, isolated backups — with monthly *tested* restores. Untested backup = no backup.
3. **Behavior over hashes.** New variants evade hash lists; they cannot avoid mass-encryption, shadow-copy deletion, and beaconing patterns.
4. **Pre-arranged help.** IR/legal/negotiator retainers and insurance fine print sorted *before* an incident — during surges, responders turn clients away.
5. **Operate degraded.** Manual fallbacks for payroll/payments/comms, an offline call tree, and cross-region cover keep the business running while systems restore.

## Suggested adoption order

1. **Week 1:** Audit checklist — edge/VPN/backup inventory vs. CISA KEV. Confirm one immutable backup and one successful test restore.
2. **Weeks 2–4:** Import detections in audit/shadow mode; canary files; tune thresholds.
3. **Month 2:** Egress allowlisting, DNS filtering, tiered admin + LAPS, phishing-resistant MFA on every remote/admin path (including the backup console).
4. **Month 3:** MIRAGE shadow pilot at the web edge; tabletop exercise from the playbooks; fix findings, re-audit.

## Relationship to MIRAGE

Lantern (`~/MIRAGE`, published as MIRAGE) is a separate Protocol-X project — a Go/NGINX defensive deception gateway used here as the web-edge layer. It is referenced, not bundled. Its shadow-mode telemetry and synthetic Labyrinth decoy provide the safe experimentation loop for Rampart's edge detections. Downloaded Lantern binaries read `LANTERN_*` first and still accept `MIRAGE_*`. The Compose demo still uses `MIRAGE_*`.

## Status & roadmap

- **Current detection pack:** 17 Sigma rules (covering process creation, PE `OriginalFileName`, LOLBAS command-line abuse, canary files, a low-severity extension signal, DNS, service state, and leftover access after a patch: new admin, MFA reset, token replay, API-key creation), 2 YARA hunt files, and 2 Suricata rule files, paired with the `mock_attack.py` verification suite (`full`, `benign`, `slow`) and enterprise Maturity Level 3 operational targets. Identity rules assume a live identity feed; this pack does not collect that feed. Hunt queries: [`detections/siem/leftover-access-hunt.md`](detections/siem/leftover-access-hunt.md). The extension rule is not a count. Operators count distinct names over five minutes with [`detections/siem/extension-count.md`](detections/siem/extension-count.md). Plant `BASTION-CANARY-DO-NOT-ENCRYPT.txt` where users and backups can both see it. LSASS exclusions belong on a verified signer, not an image name.
- **Forensic response gates:** the incident playbook records preserve-before-clean, then requires a persistence inventory, identity review, evidence pack, and tamper-evident case record before rebuild. Lawful referral is a human-owned handoff in [`playbooks/lawful-referral.md`](playbooks/lawful-referral.md). That package does not locate every evading attacker.
- **Next:** shadow-mode detections in a real environment → tune false positives → MIRAGE enforcement pilot. Offensive-model assistance (controlled adversary emulation in an isolated lab, per the blueprint's Tier rules) is planned as a follow-up improvement loop, and it is not part of the current v1.4.0 release.

## Copyright

[![Copyright 2026 Protocol-X. Free to use. Read the license.](assets/copyright.png)](LICENSE)

Copyright 2026 Protocol-X. Rampart was previously published as BASTION. The owner is unchanged.

You may use this project free of charge. Copying the code, modifying the project, redistributing it, sublicensing it, or selling copies requires prior written permission from Protocol-X. See the [license terms](LICENSE).
