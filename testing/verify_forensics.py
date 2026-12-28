#!/usr/bin/env python3
"""Verify Rampart forensic playbook gates, leftover-access hunt content, and the lawful referral package."""

from __future__ import annotations

import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def read(rel: str) -> str:
    path = ROOT / rel
    assert path.is_file(), f"missing {rel}"
    return path.read_text()


def require(text: str, needle: str, where: str) -> None:
    assert needle in text, f"{where} is missing required text: {needle!r}"


def verify_playbook() -> None:
    playbook = read("playbooks/incident-response-playbook.md")
    log = read("playbooks/case-action-log.md")
    for needle in (
        "Persistence inventory",
        "Identity review",
        "Evidence pack",
        "Tamper-evident case record",
        "Preserve-before-clean (recorded action)",
        "required before rebuild",
        "Some evading attackers will remain unlocated",
    ):
        require(playbook, needle, "playbooks/incident-response-playbook.md")
    rebuild_idx = playbook.index("## 4. Eradicate")
    reconstruct_idx = playbook.index("## 3. Reconstruct leftover access")
    assert reconstruct_idx < rebuild_idx, "leftover-access reconstruction must come before eradicate/rebuild"
    require(log, "Preserve-before-clean", "playbooks/case-action-log.md")
    require(log, "Persistence inventory", "playbooks/case-action-log.md")
    require(log, "Identity review", "playbooks/case-action-log.md")
    require(log, "Evidence pack", "playbooks/case-action-log.md")
    require(log, "Case record verified", "playbooks/case-action-log.md")
    print("[PASS] Playbook requires persistence inventory, identity review, evidence pack, and case record before rebuild")
    print("[PASS] Preserve-before-clean is a recorded action")


def verify_hunt_content() -> None:
    hunt = read("detections/siem/leftover-access-hunt.md")
    for needle in (
        "live identity feed",
        "new admin",
        "MFA reset",
        "token replay",
        "API-key creation",
        "identity-new-admin.yml",
        "identity-mfa-reset.yml",
        "identity-token-replay.yml",
        "identity-api-key-creation.yml",
        "does not locate an attacker",
    ):
        require(hunt, needle, "detections/siem/leftover-access-hunt.md")
    fixtures = ROOT / "testing" / "fixtures" / "identity" / "events.json"
    assert fixtures.is_file(), "missing identity fixtures"
    print("[PASS] Leftover-access hunt content and identity fixtures are present")


def verify_referral() -> None:
    referral = read("playbooks/lawful-referral.md")
    index = read("playbooks/evidence-index-template.csv")
    for needle in (
        "Preserved evidence index",
        "Provider-request fields",
        "Human-owned handoff",
        "This package does not locate every evading attacker",
        "Some evading attackers will remain unlocated",
        "fingerprint",
        "Preserved source IP",
    ):
        require(referral, needle, "playbooks/lawful-referral.md")
    for needle in ("sha256", "preserved_source_ip", "preserved_country", "fingerprint", "session_id", "device_id"):
        require(index, needle, "playbooks/evidence-index-template.csv")
    rows = list(csv.reader(index.splitlines()))
    assert rows, "evidence index CSV is empty"
    width = len(rows[0])
    assert width == 14, f"evidence index header should have 14 columns, got {width}"
    for i, row in enumerate(rows[1:], 2):
        assert len(row) == width, f"evidence index row {i} has {len(row)} columns, expected {width}"
    lowered = referral.lower()
    assert "does not locate every evading attacker" in lowered
    assert "will locate every" not in lowered
    print("[PASS] Lawful referral package has evidence index, provider-request fields, and human-owned handoff")
    print("[PASS] Referral package does not claim every evading attacker can be located")


def main() -> int:
    verify_playbook()
    verify_hunt_content()
    verify_referral()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
