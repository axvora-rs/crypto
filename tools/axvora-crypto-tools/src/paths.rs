//! Resolve the crypto repository root for inventory and CBOM paths.

use std::path::{Path, PathBuf};

/// Directory that owns `docs/security/` and `schemas/`.
pub fn crypto_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    match manifest_dir.parent().and_then(Path::parent) {
        Some(root) => root.to_path_buf(),
        None => manifest_dir,
    }
}

pub fn inventory_path(root: &Path) -> PathBuf {
    root.join("docs/security/crypto-inventory.json")
}

pub fn cbom_path(root: &Path) -> PathBuf {
    root.join("docs/security/cbom.cdx.json")
}

pub fn schema_dir(root: &Path) -> PathBuf {
    root.join("schemas/cyclonedx-1.6")
}
