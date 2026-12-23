//! Export the AXVORA crypto inventory as a CycloneDX 1.6 CBOM.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde_json::{Map, Value, json};
use uuid::Uuid;

const INVENTORY_SCHEMA: &str = "axvora.crypto-inventory/v1";
const CBOM_SPEC_VERSION: &str = "1.6";
const SERIAL_NAMESPACE: Uuid = Uuid::from_bytes([
    0x6f, 0x1d, 0x4e, 0x7a, 0x3b, 0x7c, 0x5a, 0x0e, 0x9d, 0x31, 0x2b, 0x8f, 0x4c, 0x6a, 0x1e, 0x05,
]);

#[derive(Debug)]
pub struct ExportError(String);

impl std::fmt::Display for ExportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl ExportError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

fn asset_map() -> BTreeMap<&'static str, AssetMapping> {
    let mut map = BTreeMap::new();
    map.insert("auth.jwt.verify", AssetMapping::algorithm("signature"));
    map.insert("transport.database.sqlx", AssetMapping::protocol("tls"));
    map.insert(
        "transport.optional.rustls-aws-lc",
        AssetMapping::protocol("tls"),
    );
    map.insert(
        "key-management.optional.openbao-transit",
        AssetMapping::algorithm("ae"),
    );
    map.insert(
        "storage.application.envelope-age",
        AssetMapping::algorithm("ae"),
    );
    map.insert(
        "signature.application.ml-dsa",
        AssetMapping::algorithm("signature"),
    );
    map
}

struct AssetMapping {
    asset_type: &'static str,
    primitive: Option<&'static str>,
    protocol_type: Option<&'static str>,
}

impl AssetMapping {
    fn algorithm(primitive: &'static str) -> Self {
        Self {
            asset_type: "algorithm",
            primitive: Some(primitive),
            protocol_type: None,
        }
    }

    fn protocol(protocol_type: &'static str) -> Self {
        Self {
            asset_type: "protocol",
            primitive: None,
            protocol_type: Some(protocol_type),
        }
    }
}

fn load_inventory(root: &Path) -> Result<Value, ExportError> {
    let path = crate::paths::inventory_path(root);
    let document: Value = serde_json::from_str(
        &fs::read_to_string(&path).map_err(|error| ExportError::new(error.to_string()))?,
    )
    .map_err(|error| ExportError::new(error.to_string()))?;
    let object = document
        .as_object()
        .ok_or_else(|| ExportError::new("inventory is not an AXVORA crypto inventory document"))?;
    if object.get("schema").and_then(Value::as_str) != Some(INVENTORY_SCHEMA) {
        return Err(ExportError::new(
            "inventory is not an AXVORA crypto inventory document",
        ));
    }
    if object.contains_key("bomFormat") || object.contains_key("specVersion") {
        return Err(ExportError::new(
            "AXVORA inventory must not be labeled as CycloneDX",
        ));
    }
    let entries = object
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| ExportError::new("inventory has no entries"))?;
    if entries.is_empty() {
        return Err(ExportError::new("inventory has no entries"));
    }
    Ok(document)
}

fn string_list(entry: &Value, field: &str) -> Vec<String> {
    entry
        .get(field)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

fn asset_component(entry: &Value, mapping: &AssetMapping) -> Result<Value, ExportError> {
    let identifier = entry
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| ExportError::new("inventory entry has no id"))?;
    let mut crypto = Map::new();
    crypto.insert("assetType".into(), json!(mapping.asset_type));
    if let Some(primitive) = mapping.primitive {
        crypto.insert(
            "algorithmProperties".into(),
            json!({ "primitive": primitive }),
        );
    }
    if let Some(protocol_type) = mapping.protocol_type {
        let protocols = string_list(entry, "protocols");
        crypto.insert(
            "protocolProperties".into(),
            json!({
                "type": protocol_type,
                "version": protocols.join("; "),
            }),
        );
    }

    let status = entry.get("status").and_then(Value::as_str).ok_or_else(|| {
        ExportError::new(format!("inventory entry `{identifier}` missing status"))
    })?;
    let implementation = entry
        .get("implementation")
        .and_then(Value::as_str)
        .unwrap_or("");
    let implementation_version = entry
        .get("implementation_version")
        .and_then(Value::as_str)
        .unwrap_or("");

    let mut properties = vec![
        json!({ "name": "axvora:inventory-status", "value": status }),
        json!({
            "name": "axvora:implementation",
            "value": format!("{implementation}@{implementation_version}")
        }),
    ];
    for algorithm in string_list(entry, "algorithms") {
        properties.push(json!({ "name": "axvora:inventory-algorithm", "value": algorithm }));
    }
    for protocol in string_list(entry, "protocols") {
        properties.push(json!({ "name": "axvora:inventory-protocol", "value": protocol }));
    }
    for used_by in string_list(entry, "components") {
        properties.push(json!({ "name": "axvora:inventory-component", "value": used_by }));
    }

    Ok(json!({
        "type": "cryptographic-asset",
        "bom-ref": format!("axvora:crypto-inventory:{identifier}"),
        "name": identifier,
        "description": entry.get("purpose").and_then(Value::as_str).unwrap_or(""),
        "cryptoProperties": Value::Object(crypto),
        "properties": properties,
    }))
}

fn build_cbom(inventory: &Value) -> Result<Value, ExportError> {
    let mappings = asset_map();
    let entries = inventory
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| ExportError::new("inventory has no entries"))?;
    let mut components = Vec::with_capacity(entries.len());
    for entry in entries {
        let identifier = entry.get("id").and_then(Value::as_str).unwrap_or("");
        let mapping = mappings.get(identifier).ok_or_else(|| {
            ExportError::new(format!(
                "inventory entry `{identifier}` has no CycloneDX mapping"
            ))
        })?;
        components.push(asset_component(entry, mapping)?);
    }
    let identifiers: Vec<&str> = components
        .iter()
        .filter_map(|component| component.get("bom-ref").and_then(Value::as_str))
        .collect();
    let unique: BTreeSet<&str> = identifiers.iter().copied().collect();
    if unique.len() != identifiers.len() {
        return Err(ExportError::new(
            "inventory entries produce duplicate bom-refs",
        ));
    }
    // Match Python: json.dumps(components, sort_keys=True, separators=(",", ":"))
    let canonical = sorted_compact_json(&Value::Array(components.clone()))?;
    let serial = Uuid::new_v5(&SERIAL_NAMESPACE, canonical.as_bytes());
    let generated_at = inventory
        .get("generated_at")
        .and_then(Value::as_str)
        .unwrap_or("");

    Ok(json!({
        "bomFormat": "CycloneDX",
        "specVersion": CBOM_SPEC_VERSION,
        "serialNumber": format!("urn:uuid:{serial}"),
        "version": 1,
        "metadata": {
            "timestamp": format!("{generated_at}T00:00:00Z"),
            "tools": [{
                "vendor": "AXVORA",
                "name": "axvora-crypto-tools",
                "version": "1"
            }],
            "component": {
                "type": "application",
                "bom-ref": "axvora:crypto-inventory",
                "name": "axvora-crypto-inventory",
                "version": "1"
            },
            "properties": [
                {
                    "name": "axvora:source-inventory",
                    "value": "docs/security/crypto-inventory.json"
                },
                {
                    "name": "axvora:source-schema",
                    "value": INVENTORY_SCHEMA
                }
            ]
        },
        "components": components,
    }))
}

fn sorted_compact_json(value: &Value) -> Result<String, ExportError> {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut parts = Vec::with_capacity(keys.len());
            for key in keys {
                let nested = sorted_compact_json(&map[key])?;
                parts.push(format!(
                    "{}:{}",
                    serde_json::to_string(key)
                        .map_err(|error| ExportError::new(error.to_string()))?,
                    nested
                ));
            }
            Ok(format!("{{{}}}", parts.join(",")))
        }
        Value::Array(items) => {
            let mut parts = Vec::with_capacity(items.len());
            for item in items {
                parts.push(sorted_compact_json(item)?);
            }
            Ok(format!("[{}]", parts.join(",")))
        }
        other => serde_json::to_string(other).map_err(|error| ExportError::new(error.to_string())),
    }
}

fn render(root: &Path) -> Result<String, ExportError> {
    let inventory = load_inventory(root)?;
    let cbom = build_cbom(&inventory)?;
    let mut rendered =
        serde_json::to_string_pretty(&cbom).map_err(|error| ExportError::new(error.to_string()))?;
    rendered.push('\n');
    Ok(rendered)
}

pub fn run(root: &Path, check: bool) -> Result<(), ExportError> {
    let rendered = render(root)?;
    let output = crate::paths::cbom_path(root);
    if check {
        let existing = fs::read_to_string(&output).unwrap_or_default();
        if existing != rendered {
            return Err(ExportError::new(
                "checked-in CBOM is stale; run axvora-crypto-tools export-cbom",
            ));
        }
        println!("CBOM is up to date");
        return Ok(());
    }
    fs::write(&output, rendered).map_err(|error| ExportError::new(error.to_string()))?;
    println!("wrote docs/security/cbom.cdx.json");
    Ok(())
}
