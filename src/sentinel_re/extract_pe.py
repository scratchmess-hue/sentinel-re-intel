"""Deterministic PE32/DLL/SYS static reverse engineering via pefile, rzpipe, and binwalk."""

from __future__ import annotations

import datetime
import hashlib
import math
import re
import shutil
import subprocess
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import pefile
import rzpipe

from sentinel_re.models import (
    DisassembledFunc,
    Dossier,
    ExportInfo,
    ImportSinkXref,
    ResourceInfo,
    SectionInfo,
)

CAPABILITY_SINKS: dict[str, str] = {
    # Injection & Evasion
    "VirtualAllocEx": "Injection & Evasion",
    "WriteProcessMemory": "Injection & Evasion",
    "CreateRemoteThread": "Injection & Evasion",
    "NtMapViewOfSection": "Injection & Evasion",
    "ZwMapViewOfSection": "Injection & Evasion",
    "LoadLibrary": "Injection & Evasion",
    "GetProcAddress": "Injection & Evasion",
    "IsDebuggerPresent": "Injection & Evasion",
    # Privilege & Kernel/Rootkit
    "AdjustTokenPrivileges": "Privilege & Kernel/Rootkit",
    "OpenProcessToken": "Privilege & Kernel/Rootkit",
    "CreateService": "Privilege & Kernel/Rootkit",
    "StartService": "Privilege & Kernel/Rootkit",
    "DeviceIoControl": "Privilege & Kernel/Rootkit",
    "ZwCreateFile": "Privilege & Kernel/Rootkit",
    "IoCreateDevice": "Privilege & Kernel/Rootkit",
    # Network & Lateral Movement
    "InternetOpen": "Network & Lateral Movement",
    "HttpSendRequest": "Network & Lateral Movement",
    "WSAStartup": "Network & Lateral Movement",
    "connect": "Network & Lateral Movement",
    "NetShareEnum": "Network & Lateral Movement",
    "WNetAddConnection2": "Network & Lateral Movement",
    "RpcBindingFromStringBinding": "Network & Lateral Movement",
}

HIGH_SIGNAL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ICS_STEP7", re.compile(r"s7otbxdx\.dll|STEP7|WinCC|S7GRAPH|SIMATIC", re.IGNORECASE)),
    ("ROOTKIT_DRIVER", re.compile(r"mrxnet|mrxcls|\\\\\.\\", re.IGNORECASE)),
    ("NTDLL_SYS", re.compile(r"ntdll\.dll|kernel32\.dll|advapi32\.dll", re.IGNORECASE)),
    ("LNK_SPREAD", re.compile(r"\.lnk\b", re.IGNORECASE)),
    ("NETWORK_IOC", re.compile(r"https?://|\b(?:\d{1,3}\.){3}\d{1,3}\b", re.IGNORECASE)),
    ("PERSISTENCE_REG", re.compile(r"CurrentVersion\\Run|Services\\|SYSTEM\\CurrentControlSet", re.IGNORECASE)),
    ("CERT_VENDOR", re.compile(r"Realtek|JMicron|VeriSign", re.IGNORECASE)),
]


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 4)


def _magic_hint(data: bytes) -> str | None:
    if data[:2] == b"MZ":
        return "PE/MZ executable"
    if data[:3] == b"UPX":
        return "UPX signature"
    if shannon_entropy(data) > 7.2 and len(data) >= 256:
        return "High-entropy (encrypted/compressed payload)"
    return None


def _run_binwalk(sample_path: Path) -> list[dict[str, Any]]:
    bw = shutil.which("binwalk")
    if not bw:
        raise RuntimeError("binwalk binary not found on PATH")
    proc = subprocess.run([bw, "--quiet", str(sample_path)], capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        raise RuntimeError(f"binwalk failed (exit={proc.returncode}): {proc.stderr}")
    findings: list[dict[str, Any]] = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line or line.startswith("DECIMAL") or line.startswith("-"):
            continue
        parts = line.split(None, 2)
        if len(parts) == 3 and parts[0].isdigit():
            findings.append({"offset_dec": int(parts[0]), "offset_hex": parts[1], "description": parts[2]})
    return findings


def _parse_resources(pe: pefile.PE) -> list[ResourceInfo]:
    resources: list[ResourceInfo] = []
    if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        return resources
    for res_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
        type_name = (
            pefile.RESOURCE_TYPE.get(res_type.struct.Id, f"TYPE_{res_type.struct.Id}")
            if not res_type.name
            else str(res_type.name)
        )
        if not hasattr(res_type, "directory"):
            continue
        for res_id in res_type.directory.entries:
            id_label = str(res_id.name) if res_id.name else str(res_id.struct.Id)
            if not hasattr(res_id, "directory"):
                continue
            for res_lang in res_id.directory.entries:
                data_rva = res_lang.data.struct.OffsetToData
                size = res_lang.data.struct.Size
                raw = pe.get_data(data_rva, size)
                resources.append(
                    ResourceInfo(
                        resource_type=type_name,
                        resource_id=id_label,
                        size=size,
                        entropy=shannon_entropy(raw),
                        magic_hint=_magic_hint(raw),
                    )
                )
    return resources


def _match_sink(sym_name: str) -> tuple[str, str] | None:
    clean = sym_name.lstrip("_")
    for sink, cat in CAPABILITY_SINKS.items():
        if clean == sink or clean.startswith(sink + "A") or clean.startswith(sink + "W") or sink in clean:
            return sink, cat
    return None


def _sanitize_mermaid_id(label: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_]", "_", label)[:48] or "node"


def analyze_pe_sample(
    sample_path: Path,
    mb_meta: dict[str, Any] | None = None,
    yara_tag: str | None = None,
) -> Dossier:
    """Run full static PE32/DLL/SYS analysis via pefile, binwalk, and rzpipe."""
    raw_bytes = sample_path.read_bytes()
    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    sha1 = hashlib.sha1(raw_bytes).hexdigest()
    md5 = hashlib.md5(raw_bytes).hexdigest()

    pe = pefile.PE(data=raw_bytes, fast_load=False)
    imphash = pe.get_imphash() or None

    ts_raw = pe.FILE_HEADER.TimeDateStamp
    compile_ts = datetime.datetime.fromtimestamp(ts_raw, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    machine = pefile.MACHINE_TYPE.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine))
    is_64 = pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS
    is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)
    is_sys = pe.OPTIONAL_HEADER.Subsystem == 1
    kind = "DLL" if is_dll else ("SYS" if is_sys else "EXE")
    pe_type = f"{'PE32+' if is_64 else 'PE32'} ({kind})"

    rich_hash = None
    rich = pe.parse_rich_header()
    if rich and rich.get("clear_data"):
        rich_hash = hashlib.md5(rich["clear_data"]).hexdigest()

    sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
    auth_present = sec_dir.VirtualAddress > 0 and sec_dir.Size > 0
    auth_note = None
    if auth_present:
        auth_note = f"Security Directory present at offset 0x{sec_dir.VirtualAddress:x} ({sec_dir.Size} bytes)"
        sec_blob = raw_bytes[sec_dir.VirtualAddress : sec_dir.VirtualAddress + sec_dir.Size]
        for vendor in (b"Realtek", b"JMicron", b"VeriSign", b"Symantec"):
            if vendor in sec_blob:
                auth_note += f"; cert blob references {vendor.decode()}"

    sections: list[SectionInfo] = []
    for sec in pe.sections:
        sname = sec.Name.rstrip(b"\x00").decode("utf-8", errors="replace")
        sdata = sec.get_data()
        ent = shannon_entropy(sdata)
        chars = sec.Characteristics
        is_rwx = bool((chars & 0x20000000) and (chars & 0x40000000) and (chars & 0x80000000))
        is_anom = ent > 7.0 or is_rwx or sname.lower() in {".stub", ".upx0", ".upx1", ".vmp0"}
        sections.append(
            SectionInfo(
                name=sname,
                virtual_address=hex(pe.OPTIONAL_HEADER.ImageBase + sec.VirtualAddress),
                virtual_size=sec.Misc_VirtualSize,
                raw_size=sec.SizeOfRawData,
                entropy=ent,
                characteristics=hex(chars),
                is_rwx=is_rwx,
                is_anomalous=is_anom,
            )
        )

    resources = _parse_resources(pe)
    binwalk_findings = _run_binwalk(sample_path)

    exports: list[ExportInfo] = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            ename = exp.name.decode("utf-8", errors="replace") if exp.name else None
            exports.append(
                ExportInfo(
                    ordinal=exp.ordinal,
                    name=ename,
                    address=hex(pe.OPTIONAL_HEADER.ImageBase + exp.address),
                )
            )

    imports: dict[str, list[str]] = {}
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("utf-8", errors="replace")
            funcs = [
                imp.name.decode("utf-8", errors="replace") if imp.name else f"ord_{imp.ordinal}"
                for imp in entry.imports
            ]
            imports[dll] = funcs

    # Rizin (rzpipe) static analysis & xref tracing
    rz = rzpipe.open(str(sample_path), flags=["-2"])
    try:
        rz.cmd("aaa")
        rz_imports = rz.cmdj("iij") or []
        rz_strings = rz.cmdj("izj") or []
        rz_entry = rz.cmdj("iej") or []

        sink_xrefs: list[ImportSinkXref] = []
        caller_sinks: dict[str, set[str]] = defaultdict(set)
        caller_strings: dict[str, set[str]] = defaultdict(set)
        caller_names: dict[str, str] = {}

        for imp in rz_imports:
            iname = imp.get("name", "")
            matched = _match_sink(iname)
            if not matched:
                continue
            sink_label, category = matched
            plt_addr = imp.get("plt") or imp.get("vaddr")
            if not plt_addr:
                continue
            xrefs = rz.cmdj(f"axtj @ {plt_addr}") or []
            for xr in xrefs:
                fcn_addr = xr.get("fcn_addr") or xr.get("from")
                if not fcn_addr:
                    continue
                addr_hex = hex(fcn_addr)
                fname = xr.get("fcn_name") or f"fcn.{fcn_addr:x}"
                caller_names[addr_hex] = fname
                caller_sinks[addr_hex].add(sink_label)
                sink_xrefs.append(
                    ImportSinkXref(
                        sink=iname,
                        category=category,
                        sink_address=hex(plt_addr),
                        caller_name=fname,
                        caller_address=addr_hex,
                    )
                )

        high_signal_strings: list[dict[str, str]] = []
        seen_strs: set[str] = set()
        for s in rz_strings:
            val = str(s.get("string", ""))
            if len(val) < 4 or val in seen_strs:
                continue
            matched_tag = None
            for tag, pat in HIGH_SIGNAL_PATTERNS:
                if pat.search(val):
                    matched_tag = tag
                    break
            if not matched_tag:
                continue
            seen_strs.add(val)
            vaddr = s.get("vaddr")
            vaddr_hex = hex(vaddr) if isinstance(vaddr, int) else "0x0"
            high_signal_strings.append({"tag": matched_tag, "value": val[:160], "address": vaddr_hex})
            if isinstance(vaddr, int) and vaddr > 0:
                sxrefs = rz.cmdj(f"axtj @ {vaddr}") or []
                for xr in sxrefs:
                    fcn_addr = xr.get("fcn_addr") or xr.get("from")
                    if not fcn_addr:
                        continue
                    addr_hex = hex(fcn_addr)
                    caller_names[addr_hex] = xr.get("fcn_name") or f"fcn.{fcn_addr:x}"
                    caller_strings[addr_hex].add(val[:60])

        # Rank top 6 highest-signal caller functions
        all_callers = set(caller_sinks.keys()) | set(caller_strings.keys())
        ranked = sorted(
            all_callers,
            key=lambda a: (len(caller_sinks[a]) * 2 + len(caller_strings[a]), a),
            reverse=True,
        )[:6]

        disassembled_callers: list[DisassembledFunc] = []
        for addr_hex in ranked:
            dis_raw = rz.cmd(f"pdf @ {addr_hex}") or ""
            lines = [ln.rstrip() for ln in dis_raw.splitlines() if ln.strip()][:50]
            disassembled_callers.append(
                DisassembledFunc(
                    name=caller_names.get(addr_hex, addr_hex),
                    address=addr_hex,
                    lines=lines,
                    matched_sinks=sorted(caller_sinks[addr_hex]),
                    matched_strings=sorted(caller_strings[addr_hex]),
                )
            )

        # Deterministic Mermaid graph TD call graph from rzpipe xref data
        edges: list[str] = ["graph TD"]
        entry_label = "EntryPoint"
        if rz_entry and isinstance(rz_entry[0].get("vaddr"), int):
            entry_label = f"Entry_{hex(rz_entry[0]['vaddr'])}"
        elif exports:
            entry_label = exports[0].name or f"Ordinal_{exports[0].ordinal}"
        entry_id = _sanitize_mermaid_id(entry_label)
        edges.append(f'    {entry_id}["{entry_label}"]')

        added_edges: set[str] = set()
        for addr_hex in ranked:
            cname = caller_names.get(addr_hex, addr_hex)
            cid = _sanitize_mermaid_id(f"{cname}_{addr_hex}")
            edges.append(f'    {cid}["{cname} ({addr_hex})"]')
            e1 = f"    {entry_id} --> {cid}"
            if e1 not in added_edges:
                edges.append(e1)
                added_edges.add(e1)
            for sink in sorted(caller_sinks[addr_hex])[:6]:
                sid = _sanitize_mermaid_id(f"sink_{sink}")
                edges.append(f'    {sid}["{sink}"]')
                e2 = f"    {cid} --> {sid}"
                if e2 not in added_edges:
                    edges.append(e2)
                    added_edges.add(e2)
            for st in sorted(caller_strings[addr_hex])[:3]:
                safe_st = st.replace('"', "'").replace("\\", "/")
                stid = _sanitize_mermaid_id(f"str_{safe_st}")
                edges.append(f'    {stid}["{safe_st}"]')
                e3 = f"    {cid} -.-> {stid}"
                if e3 not in added_edges:
                    edges.append(e3)
                    added_edges.add(e3)
        if len(edges) <= 2:
            edges.append(f'    {entry_id} --> NoStaticXrefs["No direct sink xrefs resolved"]')
        mermaid_graph = "\n".join(edges)
    finally:
        rz.quit()

    return Dossier(
        sha256=sha256,
        sha1=sha1,
        md5=md5,
        imphash=imphash,
        file_name=mb_meta.get("file_name", sample_path.name) if mb_meta else sample_path.name,
        file_size=len(raw_bytes),
        pe_type=pe_type,
        machine=machine,
        compile_timestamp=compile_ts,
        rich_header_hash=rich_hash,
        authenticode_present=auth_present,
        authenticode_note=auth_note,
        yara_tag=yara_tag,
        malwarebazaar_meta=mb_meta or {},
        sections=sections,
        resources=resources,
        binwalk_findings=binwalk_findings,
        exports=exports,
        imports=imports,
        sink_xrefs=sink_xrefs,
        high_signal_strings=high_signal_strings[:80],
        disassembled_callers=disassembled_callers,
        mermaid_call_graph=mermaid_graph,
    )
