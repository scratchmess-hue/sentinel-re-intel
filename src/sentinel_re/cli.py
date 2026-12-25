"""CLI entrypoint for Sentinel-RE static analysis, verification, and publishing."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from sentinel_re.extract_pe import analyze_pe_sample
from sentinel_re.ingest import download_and_quarantine, load_mb_auth_key, select_stuxnet_sample
from sentinel_re.ledger import compile_evidence_ledger, save_evidence_ledger
from sentinel_re.models import CapabilitySynthesis
from sentinel_re.publish import publish_dossier
from sentinel_re.stix_export import save_stix_bundle
from sentinel_re.synthesize import (
    generate_yara_rule,
    render_report_and_iocs,
    repair_yara_rule,
    synthesize_pass1,
)
from sentinel_re.verify import gate1_yara_tp, run_all_gates

REPO_ROOT = Path(__file__).resolve().parents[2]


def run_pipeline(
    sha256: str | None = None,
    yara_tag: str | None = "StuxNet_Malware_1",
    publish: bool = True,
) -> dict[str, object]:
    auth_key = load_mb_auth_key()
    mb_meta = select_stuxnet_sample(auth_key=auth_key, yara_rule=yara_tag, sha256=sha256)
    target_sha = mb_meta["sha256_hash"]
    sample_path = download_and_quarantine(
        sha256=target_sha,
        auth_key=auth_key,
        file_name_hint=mb_meta.get("file_name", ""),
    )

    dossier = analyze_pe_sample(sample_path=sample_path, mb_meta=mb_meta, yara_tag=yara_tag)
    compile_evidence_ledger(dossier)

    report_dir = REPO_ROOT / "reports" / dossier.sha256[:12]
    report_dir.mkdir(parents=True, exist_ok=True)
    save_evidence_ledger(dossier, report_dir / "evidence_ledger.json")

    cache_synth = Path(f"/data/user/0/com.vscodroid/cache/tmp/sentinel_synth_{dossier.sha256[:12]}.json")
    if cache_synth.exists():
        synth = CapabilitySynthesis.model_validate_json(cache_synth.read_text(encoding="utf-8"))
        dossier.claims = synth.claims
    else:
        synth = synthesize_pass1(dossier)
        cache_synth.write_text(synth.model_dump_json(indent=2), encoding="utf-8")
    render_report_and_iocs(dossier, synth, report_dir)
    stix_bundle = save_stix_bundle(dossier, report_dir / "stix_bundle.json")

    yar_path = report_dir / "detect.yar"
    yar_text = generate_yara_rule(dossier)
    yar_path.write_text(yar_text, encoding="utf-8")

    # Gate 1 with 1 automated LLM repair cycle if needed
    g1 = gate1_yara_tp(yar_path, sample_path)
    if not g1.passed:
        repaired = repair_yara_rule(yar_text, g1.details, dossier)
        yar_path.write_text(repaired, encoding="utf-8")

    gates = run_all_gates(dossier, sample_path, report_dir)
    all_passed = all(g.passed for g in gates)
    dossier.status = "verified" if all_passed else "failed"

    pub_urls: dict[str, str] = {}
    if all_passed and publish:
        pub_urls = publish_dossier(dossier, report_dir)
        dossier.status = "published"

    summary = {
        "sha256": dossier.sha256,
        "imphash": dossier.imphash,
        "file_name": dossier.file_name,
        "pe_type": dossier.pe_type,
        "evidence_count": len(dossier.evidence_ledger),
        "stix_object_count": len(stix_bundle.get("objects", [])),
        "gates": [g.model_dump() for g in gates],
        "all_gates_passed": all_passed,
        "publish_urls": pub_urls,
        "report_dir": str(report_dir),
    }
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(prog="sentinel-re")
    sub = parser.add_subparsers(dest="command", required=True)

    az = sub.add_parser("analyze", help="Acquire, analyze, verify, and publish a sample")
    az.add_argument("--sha256", default=None, help="Specific MalwareBazaar SHA-256")
    az.add_argument("--yara-tag", default="StuxNet_Malware_1", help="MalwareBazaar YARA rule tag")
    az.add_argument("--no-publish", action="store_true", help="Skip GitHub publish step")

    args = parser.parse_args()
    if args.command == "analyze":
        res = run_pipeline(sha256=args.sha256, yara_tag=args.yara_tag, publish=not args.no_publish)
        print(json.dumps(res, indent=2))
        if not res["all_gates_passed"]:
            sys.exit(1)


if __name__ == "__main__":
    main()
