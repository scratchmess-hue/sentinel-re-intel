"""MalwareBazaar API v1 acquisition & safe quarantine unpacking."""

from __future__ import annotations

import hashlib
import hmac
import os
import shutil
import struct
import subprocess
import tempfile
import zipfile
import zlib
from pathlib import Path
from typing import Any

import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from dotenv import load_dotenv

MB_API_URL = "https://mb-api.abuse.ch/api/v1/"
REPO_ROOT = Path(__file__).resolve().parents[2]
QUARANTINE_DIR = REPO_ROOT / "quarantine"


def load_mb_auth_key(env_path: Path | None = None) -> str:
    """Load MB_AUTH_KEY from sentinel-re/.env or process env; raise if missing."""
    target_env = env_path or (REPO_ROOT / ".env")
    if target_env.exists():
        load_dotenv(dotenv_path=target_env, override=False)
    key = os.getenv("MB_AUTH_KEY", "").strip()
    if not key:
        raise RuntimeError(
            f"MB_AUTH_KEY is missing. Set MB_AUTH_KEY in {target_env} before running ingest."
        )
    return key


def _mb_post(data: dict[str, str], auth_key: str, expect_binary: bool = False) -> Any:
    """Execute MalwareBazaar API v1 POST with trust_env=False to avoid stale proxy failures."""
    headers = {"Auth-Key": auth_key}
    with httpx.Client(trust_env=False, timeout=90.0, follow_redirects=True) as client:
        resp = client.post(MB_API_URL, headers=headers, data=data)
    if resp.status_code != 200:
        raise RuntimeError(
            f"MalwareBazaar HTTP {resp.status_code} for query={data.get('query')}: {resp.text[:300]}"
        )
    if expect_binary:
        return resp.content
    payload = resp.json()
    if payload.get("query_status") not in {"ok", "OK"}:
        raise RuntimeError(
            f"MalwareBazaar API error for query={data.get('query')}: {payload.get('query_status')} | {payload}"
        )
    return payload


def select_stuxnet_sample(
    auth_key: str,
    yara_rule: str | None = "StuxNet_Malware_1",
    sha256: str | None = None,
) -> dict[str, Any]:
    """Query MalwareBazaar for a PE32/DLL Stuxnet sample and return metadata dict."""
    if sha256:
        payload = _mb_post({"query": "get_info", "hash": sha256.strip()}, auth_key)
        rows = payload.get("data") or []
        if not rows:
            raise RuntimeError(f"MalwareBazaar returned no metadata for sha256={sha256}")
        return rows[0]

    if not yara_rule:
        raise ValueError("Either yara_rule or sha256 must be provided.")

    payload = _mb_post({"query": "get_yarainfo", "yara_rule": yara_rule}, auth_key)
    rows = payload.get("data") or []
    if not rows:
        raise RuntimeError(f"MalwareBazaar get_yarainfo returned 0 samples for yara_rule={yara_rule}")

    # Prefer PE32/DLL/EXE/SYS samples (Stuxnet core payloads are PE32 DLLs/EXEs/SYS drivers)
    pe_candidates = [
        r for r in rows
        if str(r.get("file_type", "")).lower() in {"dll", "exe", "sys", "pe32"}
        or any(str(r.get("file_name", "")).lower().endswith(ext) for ext in (".dll", ".exe", ".sys"))
    ]
    pool = pe_candidates if pe_candidates else rows
    # Prefer DLL first (classic Stuxnet dropper/core payload), then EXE, then SYS
    def _rank(item: dict[str, Any]) -> tuple[int, int]:
        ft = str(item.get("file_type", "")).lower()
        prio = 0 if ft == "dll" else (1 if ft == "exe" else (2 if ft == "sys" else 3))
        size = int(item.get("file_size") or 0)
        return (prio, -size)

    pool.sort(key=_rank)
    return pool[0]


def _extract_aes_zip_python(zip_path: Path, dest_dir: Path, password: str = "infected") -> None:
    """Decrypt WinZip AES-128/192/256 (method 99) or standard ZipCrypto archives via cryptography."""
    raw = zip_path.read_bytes()
    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            if info.compress_type != 99:
                # Standard ZipCrypto fallback
                data = zf.read(info, pwd=password.encode("utf-8"))
                out_file = dest_dir / Path(info.filename).name
                out_file.write_bytes(data)
                continue

            # Parse local file header to locate AES extra field + encrypted payload
            off = info.header_offset
            sig, _ver, _flags, _comp, _mtime, _mdate, _crc, csize, _usize, fn_len, ex_len = struct.unpack_from(
                "<IHHHHHIIIHH", raw, off
            )
            if sig != 0x04034B50:
                raise RuntimeError(f"Invalid ZIP local header signature at {off}")
            extra = raw[off + 30 + fn_len : off + 30 + fn_len + ex_len]
            aes_mode = 3  # default AES-256
            real_comp = 8  # default deflate
            idx = 0
            while idx + 4 <= len(extra):
                eid, elen = struct.unpack_from("<HH", extra, idx)
                if eid == 0x9901 and elen >= 7:
                    _ae_ver, _vendor, aes_mode, real_comp = struct.unpack_from("<HHBH", extra, idx + 4)
                    break
                idx += 4 + elen

            salt_len = {1: 8, 2: 12, 3: 16}.get(aes_mode, 16)
            key_len = {1: 16, 2: 24, 3: 32}.get(aes_mode, 32)
            data_start = off + 30 + fn_len + ex_len
            blob = raw[data_start : data_start + csize]
            salt = blob[:salt_len]
            pw_ver = blob[salt_len : salt_len + 2]
            enc_data = blob[salt_len + 2 : -10]
            auth_tag = blob[-10:]

            kdf = PBKDF2HMAC(algorithm=hashes.SHA1(), length=2 * key_len + 2, salt=salt, iterations=1000)
            derived = kdf.derive(password.encode("utf-8"))
            enc_key = derived[:key_len]
            hmac_key = derived[key_len : 2 * key_len]
            if derived[2 * key_len :] != pw_ver:
                raise RuntimeError("ZIP password verification failed (expected 'infected')")

            calc_mac = hmac.new(hmac_key, enc_data, hashlib.sha1).digest()[:10]
            if not hmac.compare_digest(calc_mac, auth_tag):
                raise RuntimeError("WinZip AES HMAC-SHA1 authentication failed")

            # WinZip AES-CTR uses little-endian 128-bit counter starting at 1
            out_chunks: list[bytes] = []
            ecb = Cipher(algorithms.AES(enc_key), modes.ECB()).encryptor()
            counter = 1
            for pos in range(0, len(enc_data), 16):
                ctr_blk = counter.to_bytes(16, "little")
                keystream = ecb.update(ctr_blk)
                blk = enc_data[pos : pos + 16]
                out_chunks.append(bytes(a ^ b for a, b in zip(blk, keystream)))
                counter += 1
            plain = b"".join(out_chunks)
            if real_comp == 8:
                plain = zlib.decompress(plain, -zlib.MAX_WBITS)
            elif real_comp != 0:
                raise RuntimeError(f"Unsupported inner ZIP compression method: {real_comp}")

            out_file = dest_dir / Path(info.filename).name
            out_file.write_bytes(plain)


def _run_7z_extract(zip_path: Path, dest_dir: Path) -> None:
    """Extract password-protected ('infected') archive via 7z or WinZip AES-256 cryptography."""
    local_7z = shutil.which("7z") or shutil.which("7za") or shutil.which("7zr")
    if local_7z:
        cmd = [local_7z, "x", "-pinfected", "-y", f"-o{dest_dir}", str(zip_path)]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        if proc.returncode != 0:
            raise RuntimeError(
                f"7z extraction failed (exit={proc.returncode}):\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}"
            )
        return
    _extract_aes_zip_python(zip_path, dest_dir, password="infected")


def download_and_quarantine(sha256: str, auth_key: str, file_name_hint: str = "") -> Path:
    """Download sample zip from MalwareBazaar, unpack in quarantine/, chmod 0400, verify SHA-256."""
    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(QUARANTINE_DIR, 0o700)

    ext = Path(file_name_hint).suffix.lower() if file_name_hint else ".bin"
    if ext not in {".dll", ".exe", ".sys", ".bin"}:
        ext = ".bin"
    final_path = QUARANTINE_DIR / f"{sha256}{ext}"

    if final_path.exists():
        os.chmod(final_path, 0o400)
        actual = hashlib.sha256(final_path.read_bytes()).hexdigest()
        if actual.lower() == sha256.lower():
            return final_path
        raise RuntimeError(f"Existing quarantined file {final_path} SHA-256 mismatch: {actual} != {sha256}")

    raw_bytes = _mb_post({"query": "get_file", "sha256_hash": sha256}, auth_key, expect_binary=True)
    if raw_bytes.startswith(b"{"):
        raise RuntimeError(f"MalwareBazaar get_file returned JSON instead of archive: {raw_bytes[:300]!r}")

    zip_path = QUARANTINE_DIR / f"{sha256}.zip"
    zip_path.write_bytes(raw_bytes)
    os.chmod(zip_path, 0o400)

    with tempfile.TemporaryDirectory(dir=str(QUARANTINE_DIR)) as tmp_str:
        tmp_dir = Path(tmp_str)
        os.chmod(tmp_dir, 0o700)
        _run_7z_extract(zip_path, tmp_dir)
        extracted = [p for p in tmp_dir.rglob("*") if p.is_file()]
        if not extracted:
            raise RuntimeError(f"7z unpacked 0 files from {zip_path}")
        target = extracted[0]
        actual_sha = hashlib.sha256(target.read_bytes()).hexdigest()
        if actual_sha.lower() != sha256.lower():
            raise RuntimeError(f"Unpacked file SHA-256 mismatch: {actual_sha} != {sha256}")
        shutil.move(str(target), str(final_path))
        os.chmod(final_path, 0o400)

    return final_path
