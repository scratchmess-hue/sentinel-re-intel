"""Mandatory 6-Gate automated verification engine."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import uuid
from pathlib import Path
from typing import Any

from sentinel_re.defang import find_defang_violations
from sentinel_re.models import Dossier, GateResult

REPO_ROOT = Path(__file__).resolve().parents[2]
_CITE_RE = re.compile(r"\[(E-\d{3,})\]")
_SHA256_RE = re.compile(r"\b[0-9a-f]{64}\b", re.IGNORECASE)
_ADDR_RE = re.compile(r"\b0x[0-9a-f]{4,16}\b", re.IGNORECASE)


def _collect_benign_binaries(limit: int = 18) -> list[Path]:
    candidates: list[Path] = []
    search_dirs = (
        Path("/data/user/0/com.vscodroid/files/usr/bin"),
        Path("/data/user/0/com.vscodroid/files/projects/.venv/bin"),
        Path("/data/data/com.vscodroid/pc/usr/bin"),
        Path("/system/bin"),
    )
    for base in search_dirs:
        if not base.exists():
            continue
        try:
            entries = sorted(base.iterdir())
        except PermissionError:
            continue
        for p in entries:
            try:
                if p.is_file() and not p.is_symlink() and p.stat().st_size > 0:
                    candidates.append(p)
            except OSError:
                continue
            if len(candidates) >= limit:
                return candidates
    return candidates


def gate1_yara_tp(yar_path: Path, sample_path: Path) -> GateResult:
    yara_bin = shutil.which("yara")
    if not yara_bin:
        return GateResult(gate="Gate 1: YARA True-Positive", passed=False, details="yara binary not found")
    proc = subprocess.run([yara_bin, "-w", str(yar_path), str(sample_path)], capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        return GateResult(
            gate="Gate 1: YARA True-Positive",
            passed=False,
            details=f"yara exited {proc.returncode}: {proc.stderr.strip()}",
        )
    matched = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    ok = len(matched) >= 1
    return GateResult(
        gate="Gate 1: YARA True-Positive",
        passed=ok,
        details=f"Matched: {matched[0]}" if ok else "Zero matches on target sample",
    )


def gate2_yara_fp(yar_path: Path) -> GateResult:
    yara_bin = shutil.which("yara")
    if not yara_bin:
        return GateResult(gate="Gate 2: YARA False-Positive", passed=False, details="yara binary not found")
    benign = _collect_benign_binaries(limit=18)
    if len(benign) < 15:
        return GateResult(
            gate="Gate 2: YARA False-Positive",
            passed=False,
            details=f"Only {len(benign)} benign binaries found (need >= 15)",
        )
    fp_hits = 0
    for b in benign:
        proc = subprocess.run([yara_bin, "-w", str(yar_path), str(b)], capture_output=True, text=True, timeout=15)
        if proc.returncode != 0:
            return GateResult(
                gate="Gate 2: YARA False-Positive",
                passed=False,
                details=f"yara error on {b}: {proc.stderr.strip()}",
            )
        if proc.stdout.strip():
            fp_hits += 1
    return GateResult(
        gate="Gate 2: YARA False-Positive",
        passed=(fp_hits == 0),
        details=f"{fp_hits}/{len(benign)} false positives",
    )


def gate3_evidence_grounding(report_path: Path, ledger_path: Path, dossier: Dossier) -> GateResult:
    report = report_path.read_text(encoding="utf-8")
    ledger_raw = json.loads(ledger_path.read_text(encoding="utf-8"))
    valid_ids = {item["id"] for item in ledger_raw}
    ledger_blob = json.dumps(ledger_raw).lower()

    # Also allow addresses present in disassembled callers / sections / mermaid / dossier
    extra_addrs = {s.virtual_address.lower() for s in dossier.sections}
    extra_addrs.update(fn.address.lower() for fn in dossier.disassembled_callers)
    for fn in dossier.disassembled_callers:
        extra_addrs.update(a.lower() for a in _ADDR_RE.findall("\n".join(fn.lines)))
    extra_addrs.update(a.lower() for a in _ADDR_RE.findall(dossier.mermaid_call_graph))
    extra_addrs.update(exp.address.lower() for exp in dossier.exports)

    missing_cites = sorted({c for c in _CITE_RE.findall(report) if c not in valid_ids})
    missing_hashes = sorted({h for h in _SHA256_RE.findall(report) if h.lower() not in ledger_blob})
    missing_addrs = sorted({
        a for a in _ADDR_RE.findall(report)
        if a.lower() not in ledger_blob and a.lower() not in extra_addrs
    })

    if missing_cites or missing_hashes or missing_addrs:
        return GateResult(
            gate="Gate 3: Evidence-Ledger Grounding",
            passed=False,
            details=f"Uncited={missing_cites}, UnknownSHA256={missing_hashes}, UnknownAddr={missing_addrs}",
        )
    cite_count = len(_CITE_RE.findall(report))
    return GateResult(
        gate="Gate 3: Evidence-Ledger Grounding",
        passed=True,
        details=f"100% grounded ({cite_count} citations verified against {len(valid_ids)} ledger items)",
    )


def gate4_defang_compliance(report_path: Path, iocs_path: Path) -> GateResult:
    violations: list[str] = []
    for p in (report_path, iocs_path):
        violations.extend(f"{p.name}:{v}" for v in find_defang_violations(p.read_text(encoding="utf-8")))
    return GateResult(
        gate="Gate 4: Defang Compliance",
        passed=(len(violations) == 0),
        details="0 undefanged URLs/IPv4s" if not violations else f"Violations: {violations[:5]}",
    )


def _is_valid_stix_id(stix_id: str) -> bool:
    if "--" not in stix_id:
        return False
    _, raw_uuid = stix_id.split("--", 1)
    try:
        u = uuid.UUID(raw_uuid)
        return u.version == 4
    except ValueError:
        return False


def gate5_stix_validity(stix_path: Path) -> GateResult:
    bundle = json.loads(stix_path.read_text(encoding="utf-8"))
    if bundle.get("type") != "bundle" or not _is_valid_stix_id(bundle.get("id", "")):
        return GateResult(gate="Gate 5: STIX 2.1 Schema Validity", passed=False, details="Invalid bundle header/UUIDv4")
    objs = bundle.get("objects") or []
    ids = {o.get("id") for o in objs if isinstance(o, dict)}
    for o in objs:
        if o.get("spec_version") != "2.1":
            return GateResult(gate="Gate 5: STIX 2.1 Schema Validity", passed=False, details=f"Missing spec_version 2.1 on {o.get('id')}")
        if not _is_valid_stix_id(o.get("id", "")):
            return GateResult(gate="Gate 5: STIX 2.1 Schema Validity", passed=False, details=f"Invalid UUIDv4 ID: {o.get('id')}")
        if o.get("type") == "relationship":
            if o.get("source_ref") not in ids or o.get("target_ref") not in ids:
                return GateResult(gate="Gate 5: STIX 2.1 Schema Validity", passed=False, details=f"Dangling relationship ref on {o.get('id')}")
    return GateResult(
        gate="Gate 5: STIX 2.1 Schema Validity",
        passed=True,
        details=f"Valid STIX 2.1 bundle with {len(objs)} objects",
    )


def gate6_git_hygiene(repo_root: Path = REPO_ROOT) -> GateResult:
    proc = subprocess.run(["git", "status", "--porcelain"], cwd=str(repo_root), capture_output=True, text=True)
    if proc.returncode != 0:
        return GateResult(gate="Gate 6: Git Hygiene", passed=False, details=f"git status failed: {proc.stderr}")
    bad: list[str] = []
    for line in proc.stdout.splitlines():
        path_part = line[3:].strip()
        if (
            path_part.startswith("quarantine/")
            or path_part == ".env"
            or path_part.endswith((".zip", ".7z", ".exe", ".dll", ".sys"))
        ):
            bad.append(path_part)
    return GateResult(
        gate="Gate 6: Git Hygiene",
        passed=(len(bad) == 0),
        details="Clean (0 quarantine/.env/binary files)" if not bad else f"Blocked files: {bad}",
    )


def run_all_gates(dossier: Dossier, sample_path: Path, report_dir: Path) -> list[GateResult]:
    results = [
        gate1_yara_tp(report_dir / "detect.yar", sample_path),
        gate2_yara_fp(report_dir / "detect.yar"),
        gate3_evidence_grounding(report_dir / "REPORT.md", report_dir / "evidence_ledger.json", dossier),
        gate4_defang_compliance(report_dir / "REPORT.md", report_dir / "iocs.json"),
        gate5_stix_validity(report_dir / "stix_bundle.json"),
        gate6_git_hygiene(REPO_ROOT),
    ]
    dossier.gates = results
    return results
