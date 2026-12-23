//! Validate the checked-in CycloneDX CBOM against the vendored schema.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use jsonschema::Validator;
use serde_json::Value;

const BOM_SCHEMA_ID: &str = "http://cyclonedx.org/schema/bom-1.6.schema.json";
const SPDX_SCHEMA_ID: &str = "http://cyclonedx.org/schema/spdx.schema.json";
const JSF_SCHEMA_ID: &str = "http://cyclonedx.org/schema/jsf-0.82.schema.json";

#[derive(Debug)]
pub struct CheckError(String);

impl std::fmt::Display for CheckError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl CheckError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

fn load(path: &Path) -> Result<Value, CheckError> {
    let text = fs::read_to_string(path).map_err(|error| CheckError::new(error.to_string()))?;
    serde_json::from_str(&text).map_err(|error| CheckError::new(error.to_string()))
}

fn build_validator(root: &Path) -> Result<Validator, CheckError> {
    let schema_dir = crate::paths::schema_dir(root);
    let bom = load(&schema_dir.join("bom-1.6.schema.json"))?;
    let spdx = load(&schema_dir.join("spdx.schema.json"))?;
    let jsf = load(&schema_dir.join("jsf-0.82.schema.json"))?;

    let registry = jsonschema::Registry::new()
        .add(BOM_SCHEMA_ID, &bom)
        .map_err(|error| CheckError::new(error.to_string()))?
        .add(SPDX_SCHEMA_ID, &spdx)
        .map_err(|error| CheckError::new(error.to_string()))?
        .add(JSF_SCHEMA_ID, &jsf)
        .map_err(|error| CheckError::new(error.to_string()))?
        .prepare()
        .map_err(|error| CheckError::new(error.to_string()))?;

    jsonschema::options()
        .with_registry(&registry)
        .offline()
        .build(&bom)
        .map_err(|error| CheckError::new(error.to_string()))
}

fn validate_schema(validator: &Validator, document: &Value) -> Result<(), CheckError> {
    if let Err(error) = validator.validate(document) {
        let location = error.instance_path().to_string();
        let location = if location.is_empty() {
            "$".to_owned()
        } else {
            location
        };
        return Err(CheckError::new(format!(
            "CBOM does not validate at {location}: {error}"
        )));
    }
    Ok(())
}

fn validate_inventory_mapping(root: &Path, document: &Value) -> Result<(), CheckError> {
    if document.get("bomFormat").and_then(Value::as_str) != Some("CycloneDX")
        || document.get("specVersion").and_then(Value::as_str) != Some("1.6")
    {
        return Err(CheckError::new("CBOM must declare CycloneDX 1.6"));
    }
    let inventory = load(&crate::paths::inventory_path(root))?;
    if inventory.get("schema").and_then(Value::as_str) != Some("axvora.crypto-inventory/v1") {
        return Err(CheckError::new(
            "inventory schema is not axvora.crypto-inventory/v1",
        ));
    }
    if inventory.get("bomFormat").is_some() || inventory.get("specVersion").is_some() {
        return Err(CheckError::new(
            "AXVORA inventory is mislabeled as CycloneDX",
        ));
    }

    let expected: BTreeSet<String> = inventory
        .get("entries")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.get("id").and_then(Value::as_str).map(str::to_owned))
        .collect();

    let components = document
        .get("components")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if components.iter().any(|component| {
        component.get("type").and_then(Value::as_str) != Some("cryptographic-asset")
    }) {
        return Err(CheckError::new(
            "every CBOM component must be a cryptographic-asset",
        ));
    }
    let actual: BTreeSet<String> = components
        .iter()
        .filter_map(|component| component.get("bom-ref").and_then(Value::as_str))
        .map(|bom_ref| {
            bom_ref
                .strip_prefix("axvora:crypto-inventory:")
                .unwrap_or(bom_ref)
                .to_owned()
        })
        .collect();
    if actual != expected {
        let missing: Vec<_> = expected.difference(&actual).cloned().collect();
        let extra: Vec<_> = actual.difference(&expected).cloned().collect();
        return Err(CheckError::new(format!(
            "CBOM components do not match inventory entries: missing={missing:?} extra={extra:?}"
        )));
    }
    Ok(())
}

fn expect_rejected(
    root: &Path,
    validator: &Validator,
    document: &Value,
    label: &str,
) -> Result<(), CheckError> {
    match (
        validate_inventory_mapping(root, document),
        validate_schema(validator, document),
    ) {
        (Err(_), _) | (_, Err(_)) => Ok(()),
        (Ok(()), Ok(())) => Err(CheckError::new(format!(
            "self-test mutation `{label}` was not rejected"
        ))),
    }
}

fn self_test(root: &Path, validator: &Validator, document: &Value) -> Result<(), CheckError> {
    let mut bad_asset = document.clone();
    bad_asset["components"][0]["cryptoProperties"]["assetType"] =
        Value::String("not-an-asset".into());
    expect_rejected(root, validator, &bad_asset, "invalid assetType")?;

    let mut missing_component = document.clone();
    if let Some(components) = missing_component
        .get_mut("components")
        .and_then(Value::as_array_mut)
    {
        components.pop();
    }
    expect_rejected(
        root,
        validator,
        &missing_component,
        "missing inventory component",
    )?;

    let mut wrong_type = document.clone();
    wrong_type["specVersion"] = Value::String("1.5".into());
    expect_rejected(root, validator, &wrong_type, "wrong spec version")?;
    Ok(())
}

pub fn run(root: &Path, run_self_test: bool) -> Result<(), CheckError> {
    let document = load(&crate::paths::cbom_path(root))?;
    validate_inventory_mapping(root, &document)?;
    let validator = build_validator(root)?;
    validate_schema(&validator, &document)?;
    if run_self_test {
        self_test(root, &validator, &document)?;
    }
    println!("CBOM ok: CycloneDX 1.6 schema valid and mapped to every inventory entry");
    Ok(())
}
