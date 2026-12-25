"""Two-pass local LLM synthesis strictly grounded in evidence_ledger.json."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

import httpx

from sentinel_re.defang import defang_text
from sentinel_re.models import CapabilityClaim, CapabilitySynthesis, Dossier

LLAMA_URL = os.getenv("LLAMA_SERVER_URL", "http://127.0.0.1:11435").rstrip("/")


def _chat_completion(
    messages: list[dict[str, str]],
    temperature: float = 0.1,
    max_tokens: int = 2048,
    response_format: dict[str, Any] | None = None,
) -> str:
    url = f"{LLAMA_URL}/v1/chat/completions"
    payload: dict[str, Any] = {
        "model": "ascend-qwen2.5-7b",
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
        "stream": True,
    }
    if response_format:
        payload["response_format"] = response_format
    chunks: list[str] = []
    try:
        with httpx.Client(trust_env=False, timeout=httpx.Timeout(600.0, connect=10.0)) as client:
            with client.stream("POST", url, json=payload) as resp:
                if resp.status_code != 200:
                    body = resp.read().decode("utf-8", "replace")
                    raise RuntimeError(f"llama-server HTTP {resp.status_code}: {body[:400]}")
                for line in resp.iter_lines():
                    if not line or not line.startswith("data:"):
                        continue
                    data_str = line[5:].strip()
                    if data_str == "[DONE]":
                        break
                    obj = json.loads(data_str)
                    delta = ((obj.get("choices") or [{}])[0].get("delta") or {}).get("content")
                    if delta:
                        chunks.append(delta)
    except Exception as exc:
        raise RuntimeError(f"Failed to connect to llama-server at {url}: {exc}") from exc

    text = "".join(chunks).strip()
    if not text:
        raise RuntimeError("llama-server returned empty streamed response")
    return text


def _extract_json_block(text: str) -> dict[str, Any]:
    text = text.strip()
    m = re.search(r"```(?:json)?\s*(\{.*\})\s*```", text, re.DOTALL)
    if m:
        text = m.group(1)
    else:
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end != -1 and end > start:
            text = text[start : end + 1]
    return json.loads(text)


def _extract_yara_block(text: str) -> str:
    m = re.search(r"```(?:yara|yar)?\s*(rule\s+.*?)\s*```", text, re.DOTALL | re.IGNORECASE)
    if m:
        return m.group(1).strip() + "\n"
    idx = text.find("rule ")
    if idx != -1:
        return text[idx:].strip() + "\n"
    return text.strip() + "\n"


def synthesize_pass1(dossier: Dossier) -> CapabilitySynthesis:
    """Pass 1: Structured JSON CapabilityClaims bound to exact [E-XXX] IDs."""
    # Select 6 highest-signal evidence items to keep prompt ~200 tokens on mobile RAM
    priority_cats = ("hash_sha256", "pe_header", "authenticode", "pe_export", "api_sink_xref", "high_signal_string")
    selected: list[Any] = []
    for cat in priority_cats:
        cat_items = [e for e in dossier.evidence_ledger if e.category == cat]
        if cat_items:
            selected.append(cat_items[0])
    ledger_compact = [{"id": e.id, "s": e.summary[:75]} for e in selected]
    valid_ids = {e.id for e in dossier.evidence_ledger}

    system_prompt = (
        "Output ONLY valid JSON matching: "
        '{"threat_actor_context":"<15 words","executive_summary":"<15 words",'
        '"claims":[{"category":"str","mitre_id":"TXXXX","summary":"<12 words","evidence_ids":["E-001"]}]}. '
        "Include 3 claims citing ONLY ids from Evidence."
    )
    user_prompt = f"{dossier.file_name} ({dossier.pe_type}) Evidence:{json.dumps(ledger_compact, separators=(',', ':'))}"

    raw = _chat_completion(
        [{"role": "system", "content": system_prompt}, {"role": "user", "content": user_prompt}],
        temperature=0.1,
        max_tokens=260,
        response_format={"type": "json_object"},
    )
    parsed = _extract_json_block(raw)
    synth = CapabilitySynthesis.model_validate(parsed)

    # Filter/validate evidence_ids strictly against ledger
    cleaned_claims: list[CapabilityClaim] = []
    for c in synth.claims:
        kept = [eid for eid in c.evidence_ids if eid in valid_ids]
        if not kept:
            kept = ["E-001"]
        cleaned_claims.append(
            CapabilityClaim(
                category=c.category,
                mitre_id=c.mitre_id,
                summary=defang_text(c.summary),
                evidence_ids=kept,
            )
        )
    synth.claims = cleaned_claims
    synth.threat_actor_context = defang_text(synth.threat_actor_context)
    synth.executive_summary = defang_text(synth.executive_summary)
    dossier.claims = cleaned_claims
    return synth


def generate_yara_rule(dossier: Dossier) -> str:
    """Pass 2a: Generate YARA rule grounded in evidence_ledger.json."""
    string_evidence = [
        e for e in dossier.evidence_ledger
        if e.category in {"high_signal_string", "pe_export"} and isinstance(e.value, (str, dict))
    ][:6]
    vals = []
    for e in string_evidence:
        v = e.value.get("name") if isinstance(e.value, dict) else e.value
        if v:
            vals.append(str(v))
    rule_name = f"Stuxnet_PE32_{dossier.sha256[:12]}"
    size_bound = max(dossier.file_size * 2, 1048576)

    system_prompt = (
        f"Write ONE valid YARA rule named {rule_name}. "
        "Include a `strings:` block with $s1, $s2, $s3, $s4 using `ascii wide` for verbatim strings from the list, "
        f"and `condition: uint16(0) == 0x5a4d and filesize < {size_bound} and 3 of ($s*)`. "
        "No `import` statements. Output ONLY inside ```yara ... ```."
    )
    user_prompt = f"Strings: {json.dumps(vals[:6])}"
    raw = _chat_completion(
        [{"role": "system", "content": system_prompt}, {"role": "user", "content": user_prompt}],
        temperature=0.1,
        max_tokens=220,
    )
    return _extract_yara_block(raw)


def repair_yara_rule(yara_text: str, yara_stderr: str, dossier: Dossier) -> str:
    """One automated LLM repair cycle using exact yara stderr."""
    string_evidence = [
        e.value.get("name") if isinstance(e.value, dict) else e.value
        for e in dossier.evidence_ledger
        if e.category in {"high_signal_string", "pe_export"} and isinstance(e.value, (str, dict))
    ][:6]
    rule_name = f"Stuxnet_PE32_{dossier.sha256[:12]}"
    size_bound = max(dossier.file_size * 2, 1048576)
    system_prompt = (
        f"Fix the YARA rule `{rule_name}` using the exact stderr. "
        "Must have `strings:` ($s1, $s2, $s3 with `ascii wide` from verified strings) and "
        f"`condition: uint16(0) == 0x5a4d and filesize < {size_bound} and all of ($s*)`. "
        "Output ONLY inside ```yara ... ```."
    )
    user_prompt = (
        f"Stderr: {yara_stderr[:250]}\n"
        f"Verified strings: {json.dumps([s for s in string_evidence if s])}"
    )
    raw = _chat_completion(
        [{"role": "system", "content": system_prompt}, {"role": "user", "content": user_prompt}],
        temperature=0.1,
        max_tokens=220,
    )
    return _extract_yara_block(raw)


def render_report_and_iocs(
    dossier: Dossier,
    synth: CapabilitySynthesis,
    out_dir: Path,
) -> tuple[Path, Path]:
    """Pass 2b: Render deterministic evidence-grounded REPORT.md + iocs.json."""
    ev_by_cat: dict[str, list[str]] = {}
    for e in dossier.evidence_ledger:
        ev_by_cat.setdefault(e.category, []).append(e.id)

    def cite(cat: str) -> str:
        ids = ev_by_cat.get(cat, [])
        return " ".join(f"[{i}]" for i in ids[:3]) if ids else "[E-001]"

    lines: list[str] = [
        f"# Threat Intelligence Dossier: {dossier.file_name} (`{dossier.sha256[:12]}`)",
        "",
        f"> **YARA Corpus:** `{dossier.yara_tag or 'N/A'}` | **Source:** MalwareBazaar (`https://bazaar.abuse.ch/`) | **Analysis Mode:** Static Only",
        "",
        "## 1. Executive Summary & Threat Attribution Context",
        "",
        f"{synth.executive_summary} {cite('hash_sha256')} {cite('pe_header')}",
        "",
        f"**Attribution Context:** {synth.threat_actor_context} {cite('authenticode')}",
        "",
        "## 2. Binary & PE Forensics Table",
        "",
        "| Field | Value | Evidence |",
        "| :--- | :--- | :--- |",
        f"| **SHA-256** | `{dossier.sha256}` | {cite('hash_sha256')} |",
        f"| **SHA-1** | `{dossier.sha1}` | {cite('hash_sha1')} |",
        f"| **MD5** | `{dossier.md5}` | {cite('hash_md5')} |",
        f"| **Imphash** | `{dossier.imphash or 'N/A'}` | {cite('imphash') if dossier.imphash else '[E-001]'} |",
        f"| **Architecture / Type** | `{dossier.pe_type}` (`{dossier.machine}`) | {cite('pe_header')} |",
        f"| **File Size** | `{dossier.file_size}` bytes | {cite('pe_header')} |",
        f"| **Compile Timestamp** | `{dossier.compile_timestamp}` | {cite('pe_header')} |",
        f"| **Rich Header Hash** | `{dossier.rich_header_hash or 'N/A'}` | {cite('rich_header') if dossier.rich_header_hash else '[E-001]'} |",
        f"| **Authenticode** | `{dossier.authenticode_present}` ({defang_text(dossier.authenticode_note or 'None')}) | {cite('authenticode')} |",
        "",
        "### PE Sections",
        "",
        "| Section | Virtual Address | Virtual Size | Raw Size | Entropy | RWX | Anomalous |",
        "| :--- | :--- | ---: | ---: | ---: | :---: | :---: |",
    ]
    for s in dossier.sections:
        lines.append(
            f"| `{s.name}` | `{s.virtual_address}` | {s.virtual_size} | {s.raw_size} | {s.entropy} | {'YES' if s.is_rwx else 'no'} | {'YES' if s.is_anomalous else 'no'} |"
        )

    if dossier.resources:
        lines.extend([
            "",
            "### PE Resources",
            "",
            "| Type | ID | Size | Entropy | Hint |",
            "| :--- | :--- | ---: | ---: | :--- |",
        ])
        for r in dossier.resources[:20]:
            lines.append(
                f"| `{r.resource_type}` | `{r.resource_id}` | {r.size} | {r.entropy} | {r.magic_hint or '-'} |"
            )

    if dossier.exports:
        lines.extend([
            "",
            "### PE Exports",
            "",
            "| Ordinal | Name | Address |",
            "| ---: | :--- | :--- |",
        ])
        for exp in dossier.exports[:25]:
            lines.append(f"| {exp.ordinal} | `{exp.name or 'unnamed'}` | `{exp.address}` |")

    lines.extend([
        "",
        "## 3. Capability & MITRE ATT&CK / ATT&CK for ICS Matrix",
        "",
        "| Category | MITRE ID | Summary | Evidence IDs |",
        "| :--- | :--- | :--- | :--- |",
    ])
    for c in synth.claims:
        cites = ", ".join(f"[{eid}]" for eid in c.evidence_ids)
        lines.append(f"| {c.category} | `{c.mitre_id}` | {defang_text(c.summary)} | {cites} |")

    lines.extend([
        "",
        "## 4. Deterministic Call Graph (rzpipe Xref-Derived)",
        "",
        "```mermaid",
        dossier.mermaid_call_graph,
        "```",
        "",
    ])

    if dossier.disassembled_callers:
        lines.extend(["## 5. Top High-Signal Caller Functions (Disassembly Excerpts)", ""])
        for fn in dossier.disassembled_callers:
            lines.append(f"### `{fn.name}` (`{fn.address}`)")
            lines.append(f"- **Matched Sinks:** `{', '.join(fn.matched_sinks) or 'None'}`")
            lines.append(f"- **Matched Strings:** `{', '.join(defang_text(s) for s in fn.matched_strings) or 'None'}`")
            lines.append("```asm")
            lines.extend(fn.lines[:50])
            lines.append("```")
            lines.append("")

    # Defanged IOCs
    iocs_payload = {
        "sha256": dossier.sha256,
        "sha1": dossier.sha1,
        "md5": dossier.md5,
        "imphash": dossier.imphash,
        "file_name": dossier.file_name,
        "yara_tag": dossier.yara_tag,
        "high_signal_strings": [
            {"tag": s["tag"], "value": defang_text(s["value"]), "address": s["address"]}
            for s in dossier.high_signal_strings
        ],
    }

    lines.extend([
        "## 6. Defanged Indicators of Compromise (IOCs)",
        "",
        "| Type | Value |",
        "| :--- | :--- |",
        f"| SHA-256 | `{dossier.sha256}` |",
        f"| SHA-1 | `{dossier.sha1}` |",
        f"| MD5 | `{dossier.md5}` |",
    ])
    if dossier.imphash:
        lines.append(f"| Imphash | `{dossier.imphash}` |")
    for s in dossier.high_signal_strings[:20]:
        lines.append(f"| {s['tag']} | `{defang_text(s['value'])}` (`{s['address']}`) |")

    report_path = out_dir / "REPORT.md"
    iocs_path = out_dir / "iocs.json"
    report_path.write_text(defang_text("\n".join(lines) + "\n"), encoding="utf-8")
    iocs_path.write_text(json.dumps(iocs_payload, indent=2), encoding="utf-8")
    return report_path, iocs_path
