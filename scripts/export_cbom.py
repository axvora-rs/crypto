#!/usr/bin/env python3
"""Export the AXVORA crypto inventory as a CycloneDX 1.6 CBOM.

The AXVORA inventory keeps its own `axvora.crypto-inventory/v1` schema. This
script maps each inventory entry to one CycloneDX cryptographic-asset
component with an explicit, reviewed asset mapping. It fails closed when an
inventory entry has no mapping, so a new entry cannot silently produce an
incomplete CBOM.

Usage:
    python3 scripts/export_cbom.py          # write docs/security/cbom.cdx.json
    python3 scripts/export_cbom.py --check  # fail if the checked-in CBOM drifts
"""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INVENTORY = ROOT / "docs/security/crypto-inventory.json"
OUTPUT = ROOT / "docs/security/cbom.cdx.json"

INVENTORY_SCHEMA = "axvora.crypto-inventory/v1"
CBOM_SPEC_VERSION = "1.6"
SERIAL_NAMESPACE = uuid.UUID("6f1d4e7a-3b7c-5a0e-9d31-2b8f4c6a1e05")

# Reviewed mapping from inventory entry id to CycloneDX crypto properties.
# assetType is required by the schema; protocol entries also declare a
# protocol type, algorithm entries a primitive. Values use the schema enums.
ASSET_MAP: dict[str, dict[str, str]] = {
    "auth.jwt.verify": {"assetType": "algorithm", "primitive": "signature"},
    "transport.database.sqlx": {"assetType": "protocol", "protocolType": "tls"},
    "transport.optional.rustls-aws-lc": {
        "assetType": "protocol",
        "protocolType": "tls",
    },
    "key-management.optional.openbao-transit": {
        "assetType": "algorithm",
        "primitive": "ae",
    },
    "storage.application.envelope-age": {"assetType": "algorithm", "primitive": "ae"},
    "signature.application.ml-dsa": {
        "assetType": "algorithm",
        "primitive": "signature",
    },
}


class ExportError(Exception):
    pass


def load_inventory() -> dict:
    document = json.loads(INVENTORY.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or document.get("schema") != INVENTORY_SCHEMA:
        raise ExportError("inventory is not an AXVORA crypto inventory document")
    if "bomFormat" in document or "specVersion" in document:
        raise ExportError("AXVORA inventory must not be labeled as CycloneDX")
    entries = document.get("entries")
    if not isinstance(entries, list) or not entries:
        raise ExportError("inventory has no entries")
    return document


def asset_component(entry: dict) -> dict:
    identifier = entry.get("id")
    mapping = ASSET_MAP.get(identifier)
    if mapping is None:
        raise ExportError(f"inventory entry `{identifier}` has no CycloneDX mapping")
    crypto: dict = {"assetType": mapping["assetType"]}
    if "primitive" in mapping:
        crypto["algorithmProperties"] = {"primitive": mapping["primitive"]}
    if "protocolType" in mapping:
        crypto["protocolProperties"] = {
            "type": mapping["protocolType"],
            "version": "; ".join(entry.get("protocols", [])),
        }
    component = {
        "type": "cryptographic-asset",
        "bom-ref": f"axvora:crypto-inventory:{identifier}",
        "name": identifier,
        "description": entry.get("purpose", ""),
        "cryptoProperties": crypto,
        "properties": [
            {"name": "axvora:inventory-status", "value": entry["status"]},
            {
                "name": "axvora:implementation",
                "value": f"{entry['implementation']}@{entry['implementation_version']}",
            },
        ],
    }
    for algorithm in entry.get("algorithms", []):
        component["properties"].append(
            {"name": "axvora:inventory-algorithm", "value": algorithm}
        )
    for protocol in entry.get("protocols", []):
        component["properties"].append(
            {"name": "axvora:inventory-protocol", "value": protocol}
        )
    for used_by in entry.get("components", []):
        component["properties"].append(
            {"name": "axvora:inventory-component", "value": used_by}
        )
    return component


def build_cbom(inventory: dict) -> dict:
    components = [asset_component(entry) for entry in inventory["entries"]]
    identifiers = [component["bom-ref"] for component in components]
    if len(set(identifiers)) != len(identifiers):
        raise ExportError("inventory entries produce duplicate bom-refs")
    canonical = json.dumps(components, sort_keys=True, separators=(",", ":"))
    serial = uuid.uuid5(SERIAL_NAMESPACE, canonical)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": CBOM_SPEC_VERSION,
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "timestamp": f"{inventory['generated_at']}T00:00:00Z",
            "tools": [{"vendor": "AXVORA", "name": "export_cbom.py", "version": "1"}],
            "component": {
                "type": "application",
                "bom-ref": "axvora:crypto-inventory",
                "name": "axvora-crypto-inventory",
                "version": "1",
            },
            "properties": [
                {
                    "name": "axvora:source-inventory",
                    "value": "docs/security/crypto-inventory.json",
                },
                {"name": "axvora:source-schema", "value": INVENTORY_SCHEMA},
            ],
        },
        "components": components,
    }


def render() -> str:
    return json.dumps(build_cbom(load_inventory()), indent=2) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="fail if the checked-in CBOM differs from the generated one",
    )
    arguments = parser.parse_args()
    try:
        rendered = render()
    except (ExportError, OSError, json.JSONDecodeError) as error:
        print(f"CBOM export failed: {error}", file=sys.stderr)
        return 1
    if arguments.check:
        if not OUTPUT.exists() or OUTPUT.read_text(encoding="utf-8") != rendered:
            print(
                "checked-in CBOM is stale; run scripts/export_cbom.py", file=sys.stderr
            )
            return 1
        print("CBOM is up to date")
        return 0
    OUTPUT.write_text(rendered, encoding="utf-8")
    print(f"wrote {OUTPUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
