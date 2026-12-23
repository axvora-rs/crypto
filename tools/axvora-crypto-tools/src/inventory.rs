//! Validate `docs/security/crypto-inventory.json` against ecosystem lockfiles.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

const SCHEMA: &str = "axvora.crypto-inventory/v1";

const REQUIRED_ENTRY_FIELDS: &[&str] = &[
    "id",
    "purpose",
    "algorithms",
    "protocols",
    "implementation",
    "implementation_version",
    "status",
    "components",
];

const ALLOWED_STATUS: &[&str] = &[
    "standardized",
    "proposed",
    "experimental",
    "implemented",
    "production_verified",
];

const SECRET_FIELD_FRAGMENTS: &[&str] = &[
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
];

#[derive(Debug)]
pub struct InventoryError(String);

impl std::fmt::Display for InventoryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl InventoryError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// Crypto lockfile plus every sibling checkout that has `.git` and `Cargo.lock`.
pub fn discover_lockfiles(root: &Path) -> Vec<PathBuf> {
    let mut lockfiles = vec![root.join("Cargo.lock")];
    if let Some(ecosystem) = root.parent()
        && ecosystem.is_dir()
    {
        let Ok(entries) = fs::read_dir(ecosystem) else {
            return lockfiles
                .into_iter()
                .filter(|path| path.is_file())
                .collect();
        };
        let mut children: Vec<PathBuf> = entries
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|child| {
                child.is_dir() && child.join(".git").exists() && child.join("Cargo.lock").is_file()
            })
            .collect();
        children.sort();
        lockfiles.extend(children.into_iter().map(|child| child.join("Cargo.lock")));
    }
    lockfiles
        .into_iter()
        .filter(|path| path.is_file())
        .collect()
}

pub fn validate(root: &Path, lock_paths: &[PathBuf]) -> Result<(), InventoryError> {
    let inventory_path = crate::paths::inventory_path(root);
    let document: Value = serde_json::from_str(
        &fs::read_to_string(&inventory_path)
            .map_err(|error| InventoryError::new(error.to_string()))?,
    )
    .map_err(|error| InventoryError::new(error.to_string()))?;
    let object = document
        .as_object()
        .ok_or_else(|| InventoryError::new("inventory must be a JSON object"))?;
    if object.get("schema").and_then(Value::as_str) != Some(SCHEMA) {
        return Err(InventoryError::new("unsupported inventory schema"));
    }
    let generated_at = object
        .get("generated_at")
        .and_then(Value::as_str)
        .unwrap_or("");
    if generated_at.trim().is_empty() {
        return Err(InventoryError::new(
            "inventory needs a generated_at timestamp",
        ));
    }
    let entries = object
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| InventoryError::new("inventory needs at least one entry"))?;
    if entries.is_empty() {
        return Err(InventoryError::new("inventory needs at least one entry"));
    }
    let mut seen = BTreeSet::new();
    for (index, entry) in entries.iter().enumerate() {
        validate_entry(entry, index, &mut seen)?;
    }
    reject_secret_fields(&document, "$")?;
    if lock_paths.is_empty() {
        return Err(InventoryError::new(
            "no Cargo.lock file is available for dependency validation",
        ));
    }
    validate_dependencies(&document, &merged_lock_versions(lock_paths)?)?;
    Ok(())
}

fn validate_entry(
    entry: &Value,
    index: usize,
    seen: &mut BTreeSet<String>,
) -> Result<(), InventoryError> {
    let object = entry
        .as_object()
        .ok_or_else(|| InventoryError::new(format!("entries[{index}] must be an object")))?;
    let identifier = object
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    if identifier.trim().is_empty() {
        return Err(InventoryError::new(format!(
            "entries[{index}] has no identifier"
        )));
    }
    if !seen.insert(identifier.clone()) {
        return Err(InventoryError::new(format!(
            "duplicate entry identifier `{identifier}`"
        )));
    }
    for field in REQUIRED_ENTRY_FIELDS {
        if !object.contains_key(*field) {
            return Err(InventoryError::new(format!(
                "entry `{identifier}` is missing `{field}`"
            )));
        }
    }
    for field in ["purpose", "implementation", "implementation_version"] {
        let value = object.get(field).and_then(Value::as_str).unwrap_or("");
        if value.trim().is_empty() {
            return Err(InventoryError::new(format!(
                "entry `{identifier}` has an empty `{field}`"
            )));
        }
    }
    for field in ["algorithms", "protocols", "components"] {
        let Some(list) = object.get(field).and_then(Value::as_array) else {
            return Err(InventoryError::new(format!(
                "entry `{identifier}` needs a non-empty `{field}` list"
            )));
        };
        if list.is_empty() {
            return Err(InventoryError::new(format!(
                "entry `{identifier}` needs a non-empty `{field}` list"
            )));
        }
        if list.iter().any(|item| {
            item.as_str()
                .map(|text| text.trim().is_empty())
                .unwrap_or(true)
        }) {
            return Err(InventoryError::new(format!(
                "entry `{identifier}` has an empty `{field}` member"
            )));
        }
    }
    let status = object.get("status").and_then(Value::as_str).unwrap_or("");
    if !ALLOWED_STATUS.contains(&status) {
        return Err(InventoryError::new(format!(
            "entry `{identifier}` has an unknown status"
        )));
    }
    Ok(())
}

fn reject_secret_fields(value: &Value, path: &str) -> Result<(), InventoryError> {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                let lowered = key.to_ascii_lowercase();
                if SECRET_FIELD_FRAGMENTS
                    .iter()
                    .any(|fragment| lowered.contains(fragment))
                {
                    return Err(InventoryError::new(format!(
                        "{path}: forbidden secret-bearing field `{key}`"
                    )));
                }
                reject_secret_fields(child, &format!("{path}.{key}"))?;
            }
        }
        Value::Array(items) => {
            for (index, child) in items.iter().enumerate() {
                reject_secret_fields(child, &format!("{path}[{index}]"))?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn load_lock_versions(
    lock_path: &Path,
) -> Result<BTreeMap<String, BTreeSet<String>>, InventoryError> {
    let text =
        fs::read_to_string(lock_path).map_err(|error| InventoryError::new(error.to_string()))?;
    let lock: toml::Value =
        toml::from_str(&text).map_err(|error| InventoryError::new(error.to_string()))?;
    let mut versions = BTreeMap::new();
    let Some(packages) = lock.get("package").and_then(|value| value.as_array()) else {
        return Ok(versions);
    };
    for package in packages {
        let name = package.get("name").and_then(|value| value.as_str());
        let version = package.get("version").and_then(|value| value.as_str());
        if let (Some(name), Some(version)) = (name, version) {
            versions
                .entry(name.to_owned())
                .or_default()
                .insert(version.to_owned());
        }
    }
    Ok(versions)
}

fn merged_lock_versions(
    lock_paths: &[PathBuf],
) -> Result<BTreeMap<String, BTreeSet<String>>, InventoryError> {
    let mut merged = BTreeMap::new();
    for lock_path in lock_paths {
        for (name, versions) in load_lock_versions(lock_path)? {
            merged
                .entry(name)
                .or_insert_with(BTreeSet::new)
                .extend(versions);
        }
    }
    Ok(merged)
}

fn validate_dependencies(
    document: &Value,
    lock_versions: &BTreeMap<String, BTreeSet<String>>,
) -> Result<(), InventoryError> {
    let dependencies = document
        .get("dependencies")
        .and_then(Value::as_array)
        .ok_or_else(|| InventoryError::new("inventory needs a dependency list"))?;
    if dependencies.is_empty() {
        return Err(InventoryError::new("inventory needs a dependency list"));
    }
    for dependency in dependencies {
        let object = dependency
            .as_object()
            .ok_or_else(|| InventoryError::new("dependency entries must be objects"))?;
        let package = object
            .get("package")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                InventoryError::new("dependency entries need package and version strings")
            })?;
        let version = object
            .get("version")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                InventoryError::new("dependency entries need package and version strings")
            })?;
        let present = lock_versions
            .get(package)
            .is_some_and(|versions| versions.contains(version));
        if !present {
            return Err(InventoryError::new(format!(
                "dependency `{package}` version is not present in any Cargo.lock"
            )));
        }
    }
    Ok(())
}

fn write_lock(path: &Path, packages: &[(&str, &str)]) -> Result<(), InventoryError> {
    let mut lines = vec!["version = 4".to_owned(), String::new()];
    for (name, version) in packages {
        lines.push("[[package]]".to_owned());
        lines.push(format!("name = \"{name}\""));
        lines.push(format!("version = \"{version}\""));
        lines.push(String::new());
    }
    fs::write(path, lines.join("\n")).map_err(|error| InventoryError::new(error.to_string()))
}

/// Prove multi-lockfile validation accepts and rejects the right cases.
pub fn self_test() -> Result<(), InventoryError> {
    let directory = tempfile::tempdir().map_err(|error| InventoryError::new(error.to_string()))?;
    let first = directory.path().join("first.lock");
    let second = directory.path().join("second.lock");
    write_lock(&first, &[("alpha", "1.0.0")])?;
    write_lock(&second, &[("beta", "2.0.0")])?;
    let merged = merged_lock_versions(&[first, second])?;

    let cases: [(&str, Value, bool); 4] = [
        (
            "dependency in either lockfile",
            serde_json::json!({"dependencies": [{"package": "beta", "version": "2.0.0"}]}),
            true,
        ),
        (
            "dependency in the first lockfile",
            serde_json::json!({"dependencies": [{"package": "alpha", "version": "1.0.0"}]}),
            true,
        ),
        (
            "dependency missing everywhere",
            serde_json::json!({"dependencies": [{"package": "gamma", "version": "3.0.0"}]}),
            false,
        ),
        (
            "dependency version mismatch",
            serde_json::json!({"dependencies": [{"package": "alpha", "version": "9.9.9"}]}),
            false,
        ),
    ];
    for (label, document, expected) in &cases {
        match validate_dependencies(document, &merged) {
            Ok(()) if *expected => println!("[self-test] PASS {label}"),
            Err(_) if !*expected => println!("[self-test] PASS {label}"),
            Ok(()) => {
                return Err(InventoryError::new(format!(
                    "self-test: {label} was accepted"
                )));
            }
            Err(_) => {
                return Err(InventoryError::new(format!(
                    "self-test: {label} was rejected"
                )));
            }
        }
    }

    match reject_secret_fields(&serde_json::json!({"entries": [{"api_key": "x"}]}), "$") {
        Err(_) => println!("[self-test] PASS secret-bearing field rejected"),
        Ok(()) => {
            return Err(InventoryError::new(
                "self-test: secret-bearing field was accepted",
            ));
        }
    }
    Ok(())
}
