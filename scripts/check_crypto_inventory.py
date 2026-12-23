#!/usr/bin/env python3
"""Validate the checked-in AXVORA crypto inventory.

Checks:
- the declared schema and a non-empty generation timestamp,
- required entry fields, unique identifiers, and non-empty list members,
- exclusion of secret-bearing fields by name,
- every listed dependency package/version against the ecosystem lockfiles.

The inventory describes the whole AXVORA ecosystem, so a dependency is
accepted when its exact version appears in any checked-out repository's
Cargo.lock. Explicit `--lockfile` arguments override discovery. The script
never prints inventory values that could be sensitive; failures name only the
entry identifier, field, or dependency package.

Usage:
    python3 scripts/check_crypto_inventory.py
    python3 scripts/check_crypto_inventory.py --lockfile ../identity/Cargo.lock
    python3 scripts/check_crypto_inventory.py --self-test
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

import tomllib

SCHEMA = "axvora.crypto-inventory/v1"
REQUIRED_ENTRY_FIELDS = (
    "id",
    "purpose",
    "algorithms",
    "protocols",
    "implementation",
    "implementation_version",
    "status",
    "components",
)
ALLOWED_STATUS = {
    "standardized",
    "proposed",
    "experimental",
    "implemented",
    "production_verified",
}
SECRET_FIELD_FRAGMENTS = (
    "secret",
    "password",
    "private_key",
    "privatekey",
    "credential",
    "bearer",
    "access_token",
    "refresh_token",
    "api_key",
    "key_bytes",
)


class InventoryError(Exception):
    pass


def repository_root() -> Path:
    return Path(__file__).resolve().parent.parent


def discover_lockfiles(root: Path) -> list[Path]:
    """The repository lockfile plus every sibling checkout's lockfile.

    Sibling checkouts are recognized by a `.git` entry so unrelated
    directories with stray lockfiles cannot satisfy an inventory claim.
    """
    lockfiles = [root / "Cargo.lock"]
    ecosystem = root.parent
    if ecosystem.is_dir():
        for child in sorted(ecosystem.iterdir()):
            if (
                child.is_dir()
                and (child / ".git").exists()
                and (child / "Cargo.lock").is_file()
            ):
                lockfiles.append(child / "Cargo.lock")
    return [path for path in lockfiles if path.is_file()]


def reject_secret_fields(value: object, path: str = "$") -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            lowered = key.lower()
            if any(fragment in lowered for fragment in SECRET_FIELD_FRAGMENTS):
                raise InventoryError(f"{path}: forbidden secret-bearing field `{key}`")
            reject_secret_fields(child, f"{path}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            reject_secret_fields(child, f"{path}[{index}]")


def load_lock_versions(lock_path: Path) -> dict[str, set[str]]:
    with lock_path.open("rb") as handle:
        lock = tomllib.load(handle)
    versions: dict[str, set[str]] = {}
    for package in lock.get("package", []):
        name = package.get("name")
        version = package.get("version")
        if isinstance(name, str) and isinstance(version, str):
            versions.setdefault(name, set()).add(version)
    return versions


def merged_lock_versions(lock_paths: list[Path]) -> dict[str, set[str]]:
    merged: dict[str, set[str]] = {}
    for lock_path in lock_paths:
        for name, versions in load_lock_versions(lock_path).items():
            merged.setdefault(name, set()).update(versions)
    return merged


def validate_entry(entry: object, index: int, seen: set[str]) -> None:
    if not isinstance(entry, dict):
        raise InventoryError(f"entries[{index}] must be an object")
    identifier = entry.get("id")
    if not isinstance(identifier, str) or not identifier.strip():
        raise InventoryError(f"entries[{index}] has no identifier")
    if identifier in seen:
        raise InventoryError(f"duplicate entry identifier `{identifier}`")
    seen.add(identifier)
    for field in REQUIRED_ENTRY_FIELDS:
        if field not in entry:
            raise InventoryError(f"entry `{identifier}` is missing `{field}`")
    for field in ("purpose", "implementation", "implementation_version"):
        value = entry[field]
        if not isinstance(value, str) or not value.strip():
            raise InventoryError(f"entry `{identifier}` has an empty `{field}`")
    for field in ("algorithms", "protocols", "components"):
        value = entry[field]
        if not isinstance(value, list) or not value:
            raise InventoryError(
                f"entry `{identifier}` needs a non-empty `{field}` list"
            )
        if any(not isinstance(item, str) or not item.strip() for item in value):
            raise InventoryError(f"entry `{identifier}` has an empty `{field}` member")
    if entry["status"] not in ALLOWED_STATUS:
        raise InventoryError(f"entry `{identifier}` has an unknown status")


def validate_dependencies(document: dict, lock_versions: dict[str, set[str]]) -> None:
    dependencies = document.get("dependencies")
    if not isinstance(dependencies, list) or not dependencies:
        raise InventoryError("inventory needs a dependency list")
    for dependency in dependencies:
        if not isinstance(dependency, dict):
            raise InventoryError("dependency entries must be objects")
        package = dependency.get("package")
        version = dependency.get("version")
        if not isinstance(package, str) or not isinstance(version, str):
            raise InventoryError("dependency entries need package and version strings")
        if version not in lock_versions.get(package, set()):
            raise InventoryError(
                f"dependency `{package}` version is not present in any Cargo.lock"
            )


def validate(root: Path, lock_paths: list[Path]) -> None:
    inventory_path = root / "docs/security/crypto-inventory.json"
    document = json.loads(inventory_path.read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        raise InventoryError("inventory must be a JSON object")
    if document.get("schema") != SCHEMA:
        raise InventoryError("unsupported inventory schema")
    generated_at = document.get("generated_at")
    if not isinstance(generated_at, str) or not generated_at.strip():
        raise InventoryError("inventory needs a generated_at timestamp")
    entries = document.get("entries")
    if not isinstance(entries, list) or not entries:
        raise InventoryError("inventory needs at least one entry")
    seen: set[str] = set()
    for index, entry in enumerate(entries):
        validate_entry(entry, index, seen)
    reject_secret_fields(document)
    if not lock_paths:
        raise InventoryError(
            "no Cargo.lock file is available for dependency validation"
        )
    validate_dependencies(document, merged_lock_versions(lock_paths))


def write_lock(path: Path, packages: dict[str, str]) -> None:
    lines = ["version = 4", ""]
    for name, version in packages.items():
        lines += [
            "[[package]]",
            f'name = "{name}"',
            f'version = "{version}"',
            "",
        ]
    path.write_text("\n".join(lines), encoding="utf-8")


def self_test() -> None:
    """Prove multi-lockfile validation accepts and rejects the right cases."""
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        first = root / "first.lock"
        second = root / "second.lock"
        write_lock(first, {"alpha": "1.0.0"})
        write_lock(second, {"beta": "2.0.0"})
        merged = merged_lock_versions([first, second])

        cases = [
            (
                "dependency in either lockfile",
                {"dependencies": [{"package": "beta", "version": "2.0.0"}]},
                True,
            ),
            (
                "dependency in the first lockfile",
                {"dependencies": [{"package": "alpha", "version": "1.0.0"}]},
                True,
            ),
            (
                "dependency missing everywhere",
                {"dependencies": [{"package": "gamma", "version": "3.0.0"}]},
                False,
            ),
            (
                "dependency version mismatch",
                {"dependencies": [{"package": "alpha", "version": "9.9.9"}]},
                False,
            ),
        ]
        for label, document, expected in cases:
            try:
                validate_dependencies(document, merged)
            except InventoryError:
                if expected:
                    raise InventoryError(f"self-test: {label} was rejected") from None
            else:
                if not expected:
                    raise InventoryError(f"self-test: {label} was accepted")
            print(f"[self-test] PASS {label}")

        try:
            reject_secret_fields({"entries": [{"api_key": "x"}]})
        except InventoryError:
            print("[self-test] PASS secret-bearing field rejected")
        else:
            raise InventoryError("self-test: secret-bearing field was accepted")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--lockfile",
        action="append",
        type=Path,
        default=None,
        help="Cargo.lock to validate dependencies against (repeatable)",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="run the validator's own positive and negative checks",
    )
    arguments = parser.parse_args()
    try:
        if arguments.self_test:
            self_test()
            return 0
        root = repository_root()
        lockfiles = (
            arguments.lockfile
            if arguments.lockfile is not None
            else discover_lockfiles(root)
        )
        validate(root, lockfiles)
    except (
        InventoryError,
        OSError,
        json.JSONDecodeError,
        tomllib.TOMLDecodeError,
    ) as error:
        print(f"crypto inventory check failed: {error}", file=sys.stderr)
        return 1
    print(f"crypto inventory ok ({len(lockfiles)} lockfile(s))")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
