#!/usr/bin/env python3
"""Validate the checked-in CycloneDX CBOM against the official schema.

Checks:
- docs/security/cbom.cdx.json validates against the vendored CycloneDX 1.6
  JSON schema (including the SPDX and JSF referenced schemas),
- every cryptographic-asset component corresponds to an inventory entry and
  every inventory entry has exactly one component,
- the AXVORA inventory keeps its own schema and is not mislabeled CycloneDX.

Requires the `jsonschema` package:
    uv run --offline --with jsonschema python3 scripts/check_cbom.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCHEMA_DIR = ROOT / "schemas/cyclonedx-1.6"
CBOM = ROOT / "docs/security/cbom.cdx.json"
INVENTORY = ROOT / "docs/security/crypto-inventory.json"
BOM_SCHEMA_ID = "http://cyclonedx.org/schema/bom-1.6.schema.json"


class CheckError(Exception):
    pass


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def validate_schema(document: dict) -> None:
    try:
        import jsonschema
        from referencing import Registry, Resource
        from referencing.jsonschema import DRAFT7
    except ImportError as error:  # pragma: no cover - environment dependent
        raise CheckError(
            f"jsonschema is required ({error}); run with "
            "`uv run --offline --with jsonschema python3 scripts/check_cbom.py`"
        ) from error

    resources = []
    for path in sorted(SCHEMA_DIR.glob("*.schema.json")):
        schema = load(path)
        resources.append(
            (
                schema["$id"],
                Resource.from_contents(schema, default_specification=DRAFT7),
            )
        )
    registry = Registry().with_resources(resources)
    bom_schema = load(SCHEMA_DIR / "bom-1.6.schema.json")
    try:
        jsonschema.Draft7Validator(bom_schema, registry=registry).validate(document)
    except jsonschema.ValidationError as error:
        location = "/".join(str(part) for part in error.absolute_path) or "$"
        raise CheckError(
            f"CBOM does not validate at {location}: {error.message}"
        ) from error


def validate_inventory_mapping(document: dict) -> None:
    if document.get("bomFormat") != "CycloneDX" or document.get("specVersion") != "1.6":
        raise CheckError("CBOM must declare CycloneDX 1.6")
    inventory = load(INVENTORY)
    if inventory.get("schema") != "axvora.crypto-inventory/v1":
        raise CheckError("inventory schema is not axvora.crypto-inventory/v1")
    if "bomFormat" in inventory or "specVersion" in inventory:
        raise CheckError("AXVORA inventory is mislabeled as CycloneDX")

    expected = {entry["id"] for entry in inventory["entries"]}
    components = document.get("components", [])
    if any(component.get("type") != "cryptographic-asset" for component in components):
        raise CheckError("every CBOM component must be a cryptographic-asset")
    actual = {
        component["bom-ref"].removeprefix("axvora:crypto-inventory:")
        for component in components
    }
    if actual != expected:
        raise CheckError(
            "CBOM components do not match inventory entries: "
            f"missing={sorted(expected - actual)} extra={sorted(actual - expected)}"
        )


def main() -> int:
    try:
        document = load(CBOM)
        validate_inventory_mapping(document)
        validate_schema(document)
        if "--self-test" in sys.argv[1:]:
            self_test(document)
    except (CheckError, OSError, json.JSONDecodeError, KeyError) as error:
        print(f"CBOM check failed: {error}", file=sys.stderr)
        return 1
    print("CBOM ok: CycloneDX 1.6 schema valid and mapped to every inventory entry")
    return 0


def self_test(document: dict) -> None:
    """Prove the gate rejects output it is supposed to reject."""
    import copy

    bad_asset = copy.deepcopy(document)
    bad_asset["components"][0]["cryptoProperties"]["assetType"] = "not-an-asset"
    expect_rejected(bad_asset, "invalid assetType")

    missing_component = copy.deepcopy(document)
    missing_component["components"].pop()
    expect_rejected(missing_component, "missing inventory component")

    wrong_type = copy.deepcopy(document)
    wrong_type["specVersion"] = "1.5"
    expect_rejected(wrong_type, "wrong spec version")


def expect_rejected(document: dict, label: str) -> None:
    try:
        validate_inventory_mapping(document)
        validate_schema(document)
    except CheckError:
        return
    raise CheckError(f"self-test mutation `{label}` was not rejected")


if __name__ == "__main__":
    raise SystemExit(main())
