"""GitHub publishing pipeline for Sentinel-RE dossiers (scratchmess-hue/sentinel-re-intel)."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

from sentinel_re.models import Dossier

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_GH_REPO = "scratchmess-hue/sentinel-re-intel"


def _clean_env() -> dict[str, str]:
    """Strip potentially stale localhost proxy env vars so gh/git reach GitHub directly."""
    env = os.environ.copy()
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
        env.pop(k, None)
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _run(cmd: list[str], cwd: Path = REPO_ROOT) -> str:
    proc = subprocess.run(cmd, cwd=str(cwd), env=_clean_env(), capture_output=True, text=True, timeout=120)
    if proc.returncode != 0:
        raise RuntimeError(f"Command failed ({proc.returncode}): {' '.join(cmd)}\nSTDERR: {proc.stderr}\nSTDOUT: {proc.stdout}")
    return proc.stdout.strip()


def update_readme_index(repo_root: Path = REPO_ROOT) -> Path:
    """Generate/update README.md with a Beginner's Guide + live Threat Intel Index table."""
    reports_dir = repo_root / "reports"
    rows: list[str] = []
    for d in sorted(reports_dir.iterdir()):
        if not d.is_dir():
            continue
        iocs_file = d / "iocs.json"
        if not iocs_file.exists():
            continue
        meta = json.loads(iocs_file.read_text(encoding="utf-8"))
        sha = meta.get("sha256", d.name)
        fname = meta.get("file_name", "unknown")
        tag = meta.get("yara_tag", "N/A")
        imphash = meta.get("imphash") or "N/A"
        rows.append(
            f"| `{sha[:12]}` | `{fname}` | `{tag}` | `{imphash}` | "
            f"[REPORT](reports/{d.name}/REPORT.md) · [STIX](reports/{d.name}/stix_bundle.json) · [YARA](reports/{d.name}/detect.yar) · [Ledger](reports/{d.name}/evidence_ledger.json) |"
        )

    table = "\n".join(rows) if rows else "| _none_ | - | - | - | - |"
    readme = f"""# Sentinel-RE: Static Malware Reverse Engineering & Evidence-Grounded CTI

> **Zero-Hallucination Static Analysis Platform** — Acquires live samples from MalwareBazaar, performs deterministic PE32/DLL/ICS static analysis (`pefile` + `rzpipe` + `binwalk`), binds every claim to an immutable `[E-XXX]` Evidence Ledger, and enforces 6 automated verification gates before publishing.

## Published Threat Intel Index

| Sample ID | File Name | YARA Corpus | Imphash | Artifacts |
| :--- | :--- | :--- | :--- | :--- |
{table}

## Malware Analysis Beginner's Guide (How Sentinel-RE Works)

1. **Safe Quarantine & Hashing (`ingest.py`)**: Samples are fetched over MalwareBazaar API v1 into `quarantine/` (`chmod 0700`) and unpacked as read-only (`chmod 0400`). We **never** execute or `chmod +x` malware.
2. **PE Header & Entropy Forensics (`extract_pe.py`)**: `pefile` inspects the DOS/COFF/Optional headers, compile timestamp, Rich header, Authenticode directory, and section Shannon entropy (flagging `> 7.0` packed/encrypted sections or `RWX` permissions), while `binwalk` scans for embedded payloads.
3. **Sink-to-Caller Cross-Referencing (`rzpipe`)**: Rizin runs `aaa` static analysis, locates dangerous Windows/ICS API sinks (`VirtualAllocEx`, `CreateService`, `DeviceIoControl`, etc.), traces callers via `axtj`, and builds a deterministic Mermaid call graph (`Entry -> Caller -> Sink`).
4. **Immutable Evidence Ledger (`ledger.py`)**: Every extracted fact gets an ID (`E-001`, `E-002`, ...). The local LLM is forbidden from asserting any capability, hash, or virtual address without citing `[E-XXX]`.
5. **6-Gate Verification (`verify.py`)**: Every dossier must pass YARA True-Positive, YARA False-Positive (0 hits on benign binaries), 100% Evidence-Ledger grounding, strict defanging (`hxxp://`, `[.]`), STIX 2.1 schema validation, and Git hygiene checks.

## Walkthrough Screenshots

| Step 1: Safe Quarantine | Step 2: PE32 & rzpipe Xrefs |
| :---: | :---: |
| ![Ingest & Quarantine](docs/screenshots/01_ingest_quarantine.png) | ![PE & rzpipe](docs/screenshots/02_pe_rzpipe_forensics.png) |

| Step 3: Evidence Ledger & STIX 2.1 | Step 4: 6-Gate Verification |
| :---: | :---: |
| ![Ledger & STIX](docs/screenshots/03_evidence_ledger_stix.png) | ![6-Gate Verification](docs/screenshots/04_six_gate_verification.png) |
"""
    readme_path = repo_root / "README.md"
    readme_path.write_text(readme, encoding="utf-8")
    return readme_path


def publish_dossier(dossier: Dossier, report_dir: Path, repo_slug: str = DEFAULT_GH_REPO) -> dict[str, str]:
    """Commit verified dossier, push to GitHub, and create Issue + Release."""
    update_readme_index(REPO_ROOT)

    # Ensure GitHub repo exists and origin remote is configured
    view_proc = subprocess.run(
        ["gh", "repo", "view", repo_slug, "--json", "url"],
        cwd=str(REPO_ROOT),
        env=_clean_env(),
        capture_output=True,
        text=True,
    )
    if view_proc.returncode != 0:
        _run(
            [
                "gh", "repo", "create", repo_slug,
                "--public",
                "--description", "Static PE32/DLL/ICS reverse engineering & evidence-grounded CTI dossiers (Stuxnet)",
            ]
        )
    repo_url = f"https://github.com/{repo_slug}"
    remote_url = f"https://github.com/{repo_slug}.git"

    remotes = _run(["git", "remote"])
    if "origin" not in remotes.splitlines():
        _run(["git", "remote", "add", "origin", remote_url])
    else:
        _run(["git", "remote", "set-url", "origin", remote_url])

    _run([
        "git", "add",
        "README.md", ".gitignore", ".env.example", "pyproject.toml",
        "docs/ci.yml", "src/", "tests/", f"reports/{report_dir.name}/",
    ])
    if (REPO_ROOT / "docs" / "screenshots").exists():
        shots = list((REPO_ROOT / "docs" / "screenshots").glob("*.png"))
        if shots:
            _run(["git", "add", "docs/screenshots/"])

    status = _run(["git", "status", "--porcelain"])
    if status:
        _run(["git", "commit", "-m", f"Publish verified Stuxnet dossier {dossier.sha256[:12]}"])
    commit_sha = _run(["git", "rev-parse", "HEAD"])
    commit_url = f"{repo_url}/commit/{commit_sha}"

    _run([
        "git",
        "-c", "credential.https://github.com.helper=",
        "-c", "credential.https://github.com.helper=!/data/user/0/com.vscodroid/files/usr/libexec/pcbin/gh auth git-credential",
        "push", "-u", "origin", "main",
    ])

    # Create GitHub Issue summarizing the dossier
    issue_title = f"[CTI Dossier] Stuxnet ({dossier.sha256[:12]}) — {dossier.file_name}"
    issue_body = (
        f"Published verified static analysis dossier for `{dossier.file_name}` (`{dossier.sha256}`).\n\n"
        f"- **SHA-256:** `{dossier.sha256}`\n"
        f"- **Imphash:** `{dossier.imphash or 'N/A'}`\n"
        f"- **Evidence Items:** `{len(dossier.evidence_ledger)}`\n"
        f"- **Report:** `reports/{report_dir.name}/REPORT.md`\n"
        f"- **STIX 2.1 Bundle:** `reports/{report_dir.name}/stix_bundle.json`\n"
        f"- **YARA Rule:** `reports/{report_dir.name}/detect.yar`\n"
    )
    issue_url = _run([
        "gh", "issue", "create",
        "--repo", repo_slug,
        "--title", issue_title,
        "--body", issue_body,
    ])

    tag = f"v0.1.0-{dossier.sha256[:12]}"
    rel_check = subprocess.run(
        ["gh", "release", "view", tag, "--repo", repo_slug],
        cwd=str(REPO_ROOT),
        env=_clean_env(),
        capture_output=True,
        text=True,
    )
    if rel_check.returncode != 0:
        _run([
            "gh", "release", "create", tag,
            str(report_dir / "REPORT.md"),
            str(report_dir / "stix_bundle.json"),
            str(report_dir / "detect.yar"),
            str(report_dir / "iocs.json"),
            str(report_dir / "evidence_ledger.json"),
            "--repo", repo_slug,
            "--title", f"Stuxnet Dossier {dossier.sha256[:12]}",
            "--notes", f"Automated 6-gate verified CTI release for {dossier.sha256}.",
        ])

    return {
        "repo_url": repo_url,
        "commit_url": commit_url,
        "issue_url": issue_url,
        "release_url": f"{repo_url}/releases/tag/{tag}",
    }
