# Sentinel-RE: Static Malware Reverse Engineering & Evidence-Grounded CTI

> **Zero-Hallucination Static Analysis Platform** — Acquires live samples from MalwareBazaar, performs deterministic PE32/DLL/ICS static analysis (`pefile` + `rzpipe` + `binwalk`), binds every claim to an immutable `[E-XXX]` Evidence Ledger, and enforces 6 automated verification gates before publishing.

## Published Threat Intel Index

| Sample ID | File Name | YARA Corpus | Imphash | Artifacts |
| :--- | :--- | :--- | :--- | :--- |
| `0e21f8580912` | `stux3.dll` | `StuxNet_Malware_1` | `be2c3036d981fa5ac54d71ba4ce15c7d` | [REPORT](reports/0e21f8580912/REPORT.md) · [STIX](reports/0e21f8580912/stix_bundle.json) · [YARA](reports/0e21f8580912/detect.yar) · [Ledger](reports/0e21f8580912/evidence_ledger.json) |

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
