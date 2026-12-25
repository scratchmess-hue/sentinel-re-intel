"""Pydantic v2 data models for Sentinel-RE evidence, dossiers, claims, and gates."""

from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field


class EvidenceItem(BaseModel):
    id: str = Field(..., pattern=r"^E-\d{3,}$")
    category: str
    summary: str
    value: Any = None
    address: str | None = None
    source: str


class SectionInfo(BaseModel):
    name: str
    virtual_address: str
    virtual_size: int
    raw_size: int
    entropy: float
    characteristics: str
    is_rwx: bool = False
    is_anomalous: bool = False


class ResourceInfo(BaseModel):
    resource_type: str
    resource_id: str
    size: int
    entropy: float
    magic_hint: str | None = None


class ExportInfo(BaseModel):
    ordinal: int
    name: str | None = None
    address: str


class ImportSinkXref(BaseModel):
    sink: str
    category: str
    sink_address: str | None = None
    caller_name: str
    caller_address: str


class DisassembledFunc(BaseModel):
    name: str
    address: str
    lines: list[str]
    matched_sinks: list[str] = Field(default_factory=list)
    matched_strings: list[str] = Field(default_factory=list)


class CapabilityClaim(BaseModel):
    category: str
    mitre_id: str
    summary: str
    evidence_ids: list[str] = Field(..., min_length=1)


class CapabilitySynthesis(BaseModel):
    threat_actor_context: str
    executive_summary: str
    claims: list[CapabilityClaim]


class GateResult(BaseModel):
    gate: str
    passed: bool
    details: str


class Dossier(BaseModel):
    sha256: str
    sha1: str
    md5: str
    imphash: str | None = None
    file_name: str
    file_size: int
    pe_type: str
    machine: str
    compile_timestamp: str
    rich_header_hash: str | None = None
    authenticode_present: bool = False
    authenticode_note: str | None = None
    yara_tag: str | None = None
    malwarebazaar_meta: dict[str, Any] = Field(default_factory=dict)
    sections: list[SectionInfo] = Field(default_factory=list)
    resources: list[ResourceInfo] = Field(default_factory=list)
    binwalk_findings: list[dict[str, Any]] = Field(default_factory=list)
    exports: list[ExportInfo] = Field(default_factory=list)
    imports: dict[str, list[str]] = Field(default_factory=dict)
    sink_xrefs: list[ImportSinkXref] = Field(default_factory=list)
    high_signal_strings: list[dict[str, str]] = Field(default_factory=list)
    disassembled_callers: list[DisassembledFunc] = Field(default_factory=list)
    mermaid_call_graph: str = "graph TD\n    Entry[EntryPoint] --> NoXrefs[NoXrefsFound]"
    evidence_ledger: list[EvidenceItem] = Field(default_factory=list)
    claims: list[CapabilityClaim] = Field(default_factory=list)
    gates: list[GateResult] = Field(default_factory=list)
    status: Literal["analyzed", "verified", "published", "failed"] = "analyzed"
