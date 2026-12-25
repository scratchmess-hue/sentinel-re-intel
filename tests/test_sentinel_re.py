"""Unit tests for Sentinel-RE defanging, ledger, STIX 2.1, and verification gates."""

from __future__ import annotations

import json
from pathlib import Path

from sentinel_re.defang import defang_text, find_defang_violations
from sentinel_re.ledger import compile_evidence_ledger, save_evidence_ledger
from sentinel_re.models import CapabilityClaim, CapabilitySynthesis, Dossier, SectionInfo
from sentinel_re.stix_export import save_stix_bundle
from sentinel_re.synthesize import render_report_and_iocs
from sentinel_re.verify import (
    gate3_evidence_grounding,
    gate4_defang_compliance,
    gate5_stix_validity,
)


def test_defang_and_allowlist() -> None:
    text = "C2 http://evil.example.com/gate.php ip 192.168.10.50 ref https://attack.mitre.org/techniques/T1055/"
    defanged = defang_text(text)
    assert "hxxp://evil[.]example[.]com/gate.php" in defanged
    assert "192[.]168[.]10[.]50" in defanged
    assert "https://attack.mitre.org/techniques/T1055/" in defanged
    assert find_defang_violations(defanged) == []


def test_ledger_stix_and_gates_3_4_5(tmp_path: Path) -> None:
    dossier = Dossier(
        sha256="a" * 64,
        sha1="b" * 40,
        md5="c" * 32,
        imphash="d" * 32,
        file_name="sample.dll",
        file_size=4096,
        pe_type="PE32 (DLL)",
        machine="IMAGE_FILE_MACHINE_I386",
        compile_timestamp="2010-06-15T12:00:00Z",
        sections=[
            SectionInfo(
                name=".stub",
                virtual_address="0x10001000",
                virtual_size=1024,
                raw_size=1024,
                entropy=7.51,
                characteristics="0xe0000020",
                is_rwx=True,
                is_anomalous=True,
            )
        ],
        high_signal_strings=[
            {"tag": "ICS_STEP7", "value": "s7otbxdx.dll", "address": "0x10002000"},
            {"tag": "NETWORK_IOC", "value": "http://192.0.2.10/index.php", "address": "0x10002100"},
        ],
    )
    compile_evidence_ledger(dossier)
    ledger_path = tmp_path / "evidence_ledger.json"
    save_evidence_ledger(dossier, ledger_path)

    synth = CapabilitySynthesis(
        threat_actor_context="Historical ICS targeting sample.",
        executive_summary="Static analysis identified an anomalous RWX .stub section.",
        claims=[
            CapabilityClaim(
                category="ICS Impact",
                mitre_id="T0836",
                summary="References s7otbxdx.dll for STEP7 interaction.",
                evidence_ids=["E-001", "E-006"],
            )
        ],
    )
    dossier.claims = synth.claims
    report_path, iocs_path = render_report_and_iocs(dossier, synth, tmp_path)
    stix_path = tmp_path / "stix_bundle.json"
    save_stix_bundle(dossier, stix_path)

    g3 = gate3_evidence_grounding(report_path, ledger_path, dossier)
    g4 = gate4_defang_compliance(report_path, iocs_path)
    g5 = gate5_stix_validity(stix_path)

    assert g3.passed, g3.details
    assert g4.passed, g4.details
    assert g5.passed, g5.details
    assert json.loads(stix_path.read_text())["type"] == "bundle"
