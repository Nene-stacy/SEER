"""
Windows security posture: the SEER agent's equivalent of Wazuh's
configuration assessment. Weak settings become findings on the
Vulnerabilities page, with the fix, and close themselves once fixed.
"""

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.agent import Inventory
from app.core.database import Base
from app.models.organization import Organization
from app.models.vulnerability import VulnerabilityFinding, VulnerabilityTarget
from app.services.vulnerability import scanning, windows
from app.services.vulnerability.findings import CRITICAL, HIGH

SAFE = {
    "defender_realtime": True, "defender_antivirus": True, "defender_signature_age_days": 0,
    "defender_tamper_protection": True, "firewall_profiles_off": [], "smb1_enabled": False,
    "rdp_enabled": True, "rdp_nla": True, "uac_enabled": True, "guest_enabled": False,
    "autologon_password": False, "wdigest_plaintext": False, "lsa_protection": True,
    "llmnr_enabled": False, "bitlocker_system_drive": True,
}


def inventory(**posture):
    return {
        "manager": "windows", "os_id": "windows", "os_name": "Microsoft Windows 11 Pro",
        "os_version": "10.0.26100", "os_build": "26100", "packages": [],
        "hotfixes": [{"id": "KB5048667", "installed_on": "2026-11-20"}],
        "posture": {**SAFE, **posture},
    }


def posture_checks(findings):
    return {f.check.removeprefix(windows.POSTURE_PREFIX) for f in findings if f.check.startswith(windows.POSTURE_PREFIX)}


def test_a_well_configured_machine_has_no_posture_findings():
    assert posture_checks(windows.posture_findings(inventory())) == set()


def test_each_weak_setting_is_reported():
    cases = {
        "defender_off": {"defender_realtime": False},
        "defender_outdated": {"defender_signature_age_days": 30},
        "firewall_off": {"firewall_profiles_off": ["Public"]},
        "smb1_enabled": {"smb1_enabled": True},
        "rdp_without_nla": {"rdp_nla": False},
        "uac_off": {"uac_enabled": False},
        "guest_enabled": {"guest_enabled": True},
        "autologon_password": {"autologon_password": True},
        "wdigest_plaintext": {"wdigest_plaintext": True},
        "lsa_unprotected": {"lsa_protection": False},
        "llmnr_enabled": {"llmnr_enabled": True},
        "bitlocker_off": {"bitlocker_system_drive": False},
        "tamper_protection_off": {"defender_tamper_protection": False},
    }
    for expected, weak in cases.items():
        assert posture_checks(windows.posture_findings(inventory(**weak))) == {expected}, expected


def test_the_worst_settings_are_rated_highest():
    found = {f.check: f for f in windows.posture_findings(inventory(defender_realtime=False, wdigest_plaintext=True, smb1_enabled=True))}
    assert found["windows_posture_defender_off"].severity == CRITICAL
    assert found["windows_posture_wdigest_plaintext"].severity == CRITICAL
    assert found["windows_posture_smb1_enabled"].severity == HIGH


def test_rdp_switched_off_needs_no_nla():
    assert posture_checks(windows.posture_findings(inventory(rdp_enabled=False, rdp_nla=False))) == set()


def test_unknown_facts_are_never_guessed_into_findings():
    """Defender in passive mode (another antivirus), a Home edition without
    BitLocker: the agent sends null, and null is not a weakness."""
    unknown = {key: None for key in SAFE if key != "firewall_profiles_off"}
    assert posture_checks(windows.posture_findings(inventory(**unknown))) == set()


def test_evidence_says_what_was_seen():
    found = windows.posture_findings(inventory(firewall_profiles_off=["Public", "Private"]))
    assert "Public, Private" in found[0].evidence
    assert "Set-NetFirewallProfile" in found[0].remediation


def test_machines_without_posture_reports_are_unaffected():
    plain = inventory()
    del plain["posture"]
    assert windows.posture_findings(plain) == []
    assert windows.assess(plain)["posture_reported"] is False


# --- the agent API keeps what it used to drop --------------------------------


def test_the_inventory_api_keeps_windows_build_updates_and_posture():
    stored = Inventory.model_validate({
        **inventory(smb1_enabled=True),
        "packages": [{"name": "Google Chrome", "version": "131.0", "publisher": "Google LLC"}],
    }).model_dump()

    assert stored["os_build"] == "26100"
    assert stored["hotfixes"][0]["id"] == "KB5048667"
    assert stored["packages"][0]["publisher"] == "Google LLC"
    assert stored["posture"]["smb1_enabled"] is True
    # The update check can finally see the updates.
    assert "windows_updates_unknown" not in {f.check for f in windows.patch_findings(stored)}


# --- fixed settings close their findings ------------------------------------


@pytest.fixture
def db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(bind=engine, autoflush=False, autocommit=False)()
    session.add(Organization(name="Org", slug="org"))
    session.commit()
    yield session
    session.close()


def test_a_fixed_setting_closes_its_finding_and_nothing_else(db):
    target = VulnerabilityTarget(tenant_id=1, kind="device", name="FINANCE-PC")
    db.add(target)
    db.commit()

    weak = windows.posture_findings(inventory(smb1_enabled=True, guest_enabled=True))
    package = windows.Finding(check="vulnerable_package", title="old 7-Zip", severity=3, impact="i",
                              remediation="update", details={"path": "7zip"})
    scanning._record(db, target, [*weak, package], False, windows.POSTURE_PREFIX)
    db.commit()

    # SMBv1 switched off; Guest still on. The package finding is not posture,
    # and a device scan cannot prove it gone, so it must stay open.
    still_weak = windows.posture_findings(inventory(guest_enabled=True))
    counts = scanning._record(db, target, still_weak, False, windows.POSTURE_PREFIX)
    db.commit()

    status = {row.check: row.status for row in db.query(VulnerabilityFinding)}
    assert status == {
        "windows_posture_smb1_enabled": "FIXED",
        "windows_posture_guest_enabled": "OPEN",
        "vulnerable_package": "OPEN",
    }
    assert counts["fixed"] == 1
