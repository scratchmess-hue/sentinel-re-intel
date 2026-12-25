"""Standards-compliant STIX 2.1 bundle generator."""

from __future__ import annotations

import datetime
import json
import uuid
from pathlib import Path
from typing import Any

from sentinel_re.defang import defang_text
from sentinel_re.models import Dossier


def _now_stix() -> str:
    return datetime.datetime.now(tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def build_stix_bundle(dossier: Dossier) -> dict[str, Any]:
    now = _now_stix()
    objects: list[dict[str, Any]] = []

    malware_id = f"malware--{uuid.uuid4()}"
    file_id = f"file--{uuid.uuid4()}"
    indicator_id = f"indicator--{uuid.uuid4()}"

    objects.append(
        {
            "type": "malware",
            "spec_version": "2.1",
            "id": malware_id,
            "created": now,
            "modified": now,
            "name": f"Stuxnet ({dossier.sha256[:12]})",
            "is_family": False,
            "malware_types": ["worm", "rootkit", "dropper"],
            "description": defang_text(
                f"Static PE analysis of {dossier.file_name} ({dossier.pe_type}, SHA-256 {dossier.sha256})."
            ),
        }
    )

    objects.append(
        {
            "type": "file",
            "spec_version": "2.1",
            "id": file_id,
            "name": dossier.file_name,
            "size": dossier.file_size,
            "hashes": {
                "SHA-256": dossier.sha256,
                "SHA-1": dossier.sha1,
                "MD5": dossier.md5,
            },
        }
    )
    # Note: STIX 2.1 SCOs like file still accept spec_version: "2.1" for strict validators
    objects[-1]["spec_version"] = "2.1"

    objects.append(
        {
            "type": "indicator",
            "spec_version": "2.1",
            "id": indicator_id,
            "created": now,
            "modified": now,
            "name": f"SHA-256 indicator for {dossier.file_name}",
            "pattern": f"[file:hashes.'SHA-256' = '{dossier.sha256}']",
            "pattern_type": "stix",
            "valid_from": now,
            "indicator_types": ["malicious-activity"],
        }
    )

    objects.append(
        {
            "type": "relationship",
            "spec_version": "2.1",
            "id": f"relationship--{uuid.uuid4()}",
            "created": now,
            "modified": now,
            "relationship_type": "indicates",
            "source_ref": indicator_id,
            "target_ref": malware_id,
        }
    )

    objects.append(
        {
            "type": "relationship",
            "spec_version": "2.1",
            "id": f"relationship--{uuid.uuid4()}",
            "created": now,
            "modified": now,
            "relationship_type": "related-to",
            "source_ref": malware_id,
            "target_ref": file_id,
        }
    )

    seen_mitre: dict[str, str] = {}
    for claim in dossier.claims:
        mitre_id = claim.mitre_id.strip()
        if mitre_id not in seen_mitre:
            ap_id = f"attack-pattern--{uuid.uuid4()}"
            seen_mitre[mitre_id] = ap_id
            objects.append(
                {
                    "type": "attack-pattern",
                    "spec_version": "2.1",
                    "id": ap_id,
                    "created": now,
                    "modified": now,
                    "name": f"{mitre_id}: {claim.category}",
                    "description": defang_text(claim.summary),
                    "external_references": [
                        {
                            "source_name": "mitre-attack",
                            "external_id": mitre_id,
                            "url": f"https://attack.mitre.org/techniques/{mitre_id.replace('.', '/')}/",
                        }
                    ],
                }
            )
            objects.append(
                {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": f"relationship--{uuid.uuid4()}",
                    "created": now,
                    "modified": now,
                    "relationship_type": "uses",
                    "source_ref": malware_id,
                    "target_ref": ap_id,
                }
            )

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }


def save_stix_bundle(dossier: Dossier, out_path: Path) -> dict[str, Any]:
    bundle = build_stix_bundle(dossier)
    out_path.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    return bundle
