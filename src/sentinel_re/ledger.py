"""Deterministic Evidence Ledger compiler (E-001..E-NNN) for zero-hallucination CTI."""

from __future__ import annotations

import json
from pathlib import Path
from sentinel_re.defang import defang_text
from sentinel_re.models import Dossier, EvidenceItem


def compile_evidence_ledger(dossier: Dossier) -> list[EvidenceItem]:
    """Assign immutable E-XXX IDs to every extracted static analysis fact."""
    items: list[EvidenceItem] = []
    counter = 1

    def add(category: str, summary: str, value: object = None, address: str | None = None, source: str = "pefile") -> None:
        nonlocal counter
        items.append(
            EvidenceItem(
                id=f"E-{counter:03d}",
                category=category,
                summary=defang_text(summary),
                value=value,
                address=address,
                source=source,
            )
        )
        counter += 1

    # Core PE identity & headers
    add("hash_sha256", f"Sample SHA-256: {dossier.sha256}", value=dossier.sha256, source="hashlib")
    add("hash_sha1", f"Sample SHA-1: {dossier.sha1}", value=dossier.sha1, source="hashlib")
    add("hash_md5", f"Sample MD5: {dossier.md5}", value=dossier.md5, source="hashlib")
    if dossier.imphash:
        add("imphash", f"PE Import Hash (imphash): {dossier.imphash}", value=dossier.imphash)
    add(
        "pe_header",
        f"Architecture {dossier.pe_type}, machine {dossier.machine}, size {dossier.file_size} bytes, compile timestamp {dossier.compile_timestamp}",
        value={"pe_type": dossier.pe_type, "machine": dossier.machine, "compile_timestamp": dossier.compile_timestamp},
    )
    if dossier.rich_header_hash:
        add("rich_header", f"Rich Header MD5 hash: {dossier.rich_header_hash}", value=dossier.rich_header_hash)
    add(
        "authenticode",
        f"Authenticode directory present={dossier.authenticode_present}" + (f" ({dossier.authenticode_note})" if dossier.authenticode_note else ""),
        value={"present": dossier.authenticode_present, "note": dossier.authenticode_note},
    )

    # Sections
    for sec in dossier.sections:
        flags = []
        if sec.is_rwx:
            flags.append("RWX")
        if sec.entropy > 7.0:
            flags.append("HIGH_ENTROPY>7.0")
        if sec.is_anomalous and not flags:
            flags.append("ANOMALOUS_NAME")
        flag_str = f" [{', '.join(flags)}]" if flags else ""
        add(
            "pe_section",
            f"Section {sec.name} at {sec.virtual_address}: vsize={sec.virtual_size}, rsize={sec.raw_size}, entropy={sec.entropy}{flag_str}",
            value=sec.model_dump(),
            address=sec.virtual_address,
        )

    # Resources & Binwalk
    for res in dossier.resources[:25]:
        hint = f" ({res.magic_hint})" if res.magic_hint else ""
        add(
            "pe_resource",
            f"Resource {res.resource_type}/{res.resource_id}: size={res.size}, entropy={res.entropy}{hint}",
            value=res.model_dump(),
        )
    for bw in dossier.binwalk_findings[:20]:
        add(
            "binwalk",
            f"Binwalk signature at {bw['offset_hex']}: {bw['description']}",
            value=bw,
            address=bw["offset_hex"],
            source="binwalk",
        )

    # Exports
    for exp in dossier.exports[:30]:
        add(
            "pe_export",
            f"Export ordinal {exp.ordinal} ({exp.name or 'unnamed'}) at {exp.address}",
            value=exp.model_dump(),
            address=exp.address,
        )

    # Sink-to-caller xrefs
    seen_xrefs: set[tuple[str, str]] = set()
    for xr in dossier.sink_xrefs:
        key = (xr.sink, xr.caller_address)
        if key in seen_xrefs:
            continue
        seen_xrefs.add(key)
        add(
            "api_sink_xref",
            f"[{xr.category}] Import sink {xr.sink} ({xr.sink_address}) called by {xr.caller_name} at {xr.caller_address}",
            value=xr.model_dump(),
            address=xr.caller_address,
            source="rzpipe",
        )

    # High-signal strings
    for st in dossier.high_signal_strings[:40]:
        add(
            "high_signal_string",
            f"[{st['tag']}] String '{defang_text(st['value'])}' at {st['address']}",
            value=defang_text(st["value"]),
            address=st["address"],
            source="rzpipe",
        )

    # Top disassembled callers
    for fn in dossier.disassembled_callers:
        add(
            "disassembled_caller",
            f"Caller {fn.name} at {fn.address} references sinks={fn.matched_sinks} strings={ [defang_text(s) for s in fn.matched_strings] }",
            value={"name": fn.name, "address": fn.address, "line_count": len(fn.lines)},
            address=fn.address,
            source="rzpipe",
        )

    dossier.evidence_ledger = items
    return items


def save_evidence_ledger(dossier: Dossier, out_path: Path) -> None:
    payload = [item.model_dump() for item in dossier.evidence_ledger]
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
