//! Refresh the NIST catalog and write a local policy the next scan will load.

use crate::error::Error;
use crate::policy::{Policy, PolicyFile, DEFAULT_CATALOG_URL};
use std::fs;
use std::path::{Path, PathBuf};

const BUNDLED_POLICY: &str = include_str!("../policy/pqgate.json");

pub fn sync_policy(from: Option<&str>, output: &Path) -> Result<String, Error> {
    let source = from.unwrap_or(DEFAULT_CATALOG_URL);
    let catalog_text = read_source(source)?;
    let catalog: serde_json::Value = serde_json::from_str(&catalog_text)?;
    if catalog.get("records").is_none() {
        return Err(Error::Sync(
            "sync source is not a NIST crypto-status catalog (missing records)".into(),
        ));
    }
    fs::create_dir_all(output)?;
    let catalog_path = output.join("crypto-status.json");
    fs::write(&catalog_path, catalog_text)?;

    let mut policy: PolicyFile = if output.join("policy.json").is_file() {
        serde_json::from_str(&fs::read_to_string(output.join("policy.json"))?)?
    } else {
        serde_json::from_str(BUNDLED_POLICY)?
    };
    let version = catalog
        .get("dataset")
        .and_then(|dataset| dataset.get("version"))
        .and_then(|value| value.as_str())
        .unwrap_or("unknown");
    policy.id = format!("nist-catalog-{version}");
    policy.source = format!("NIST crypto-status catalog {version} from {source}");
    policy.catalog = Some("crypto-status.json".into());
    policy.catalog_url = if source.starts_with("http") {
        source.to_string()
    } else {
        DEFAULT_CATALOG_URL.to_string()
    };
    fs::write(
        output.join("policy.json"),
        serde_json::to_string_pretty(&policy)? + "\n",
    )?;
    let loaded = Policy::from_path(&output.join("policy.json"), &crate::policy::today())?;
    Ok(format!(
        "synced {} ({} detectors) into {}",
        loaded.id,
        loaded.rules.len(),
        output.display()
    ))
}

fn read_source(source: &str) -> Result<String, Error> {
    if source.starts_with("http://") || source.starts_with("https://") {
        let mut response = ureq::get(source)
            .call()
            .map_err(|err| Error::Sync(format!("could not download {source}: {err}")))?;
        response
            .body_mut()
            .read_to_string()
            .map_err(|err| Error::Sync(format!("could not read {source}: {err}")))
    } else {
        fs::read_to_string(source).map_err(Error::from)
    }
}

pub fn default_output() -> PathBuf {
    PathBuf::from(".pqgate")
}
