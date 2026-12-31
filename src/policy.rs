//! Versioned transition policy. Detectors live with the policy so a later
//! recommendation can add a pattern or change a cutoff without a new binary.
//! `sync` refreshes the NIST catalog; `--as-of` evaluates the same catalog on
//! another date.

use crate::error::Error;
use crate::model::{Agility, Hndl, PolicyStatus, Role};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use time::OffsetDateTime;

const BUNDLED_POLICY: &str = include_str!("../policy/pqgate.json");
const BUNDLED_CATALOG: &str = include_str!("../policy/nist/crypto-status.json");
pub const DEFAULT_CATALOG_URL: &str =
    "https://csrc.nist.gov/csrc/media/Projects/crypto-transitions/data/crypto-status.json";

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PolicyFile {
    pub id: String,
    pub source: String,
    #[serde(default)]
    pub catalog: Option<String>,
    #[serde(default = "default_catalog_url")]
    pub catalog_url: String,
    pub gate: GatePolicy,
    pub rules: Vec<RuleSpec>,
}

fn default_catalog_url() -> String {
    DEFAULT_CATALOG_URL.to_string()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct GatePolicy {
    pub block_statuses: Vec<String>,
    pub block_deprecated_below_bits: u32,
    pub block_agility: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RuleSpec {
    pub id: String,
    pub pattern: String,
    pub algorithm: String,
    pub role: String,
    pub hndl: String,
    pub agility: String,
    pub summary: String,
    #[serde(default)]
    pub curve_bits: Option<u32>,
    #[serde(default)]
    pub hybrid: bool,
    #[serde(default)]
    pub nist: Option<NistRef>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct NistRef {
    pub record: String,
    #[serde(rename = "use")]
    pub usage: String,
    #[serde(default)]
    pub parameters: Option<Value>,
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub id: String,
    pub source: String,
    pub as_of: String,
    pub catalog_url: String,
    pub gate: GatePolicy,
    pub rules: Vec<RuleSpec>,
    catalog: Catalog,
}

#[derive(Debug, Clone, Deserialize)]
struct Catalog {
    #[serde(default)]
    dataset: Dataset,
    records: Vec<CatalogRecord>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct Dataset {
    #[serde(default)]
    version: String,
}

#[derive(Debug, Clone, Deserialize)]
struct CatalogRecord {
    id: String,
    status: Vec<StatusRow>,
}

#[derive(Debug, Clone, Deserialize)]
struct StatusRow {
    uses: Vec<String>,
    #[serde(default)]
    parameters: Option<Value>,
    timeline: Vec<TimelineEntry>,
}

#[derive(Debug, Clone, Deserialize)]
struct TimelineEntry {
    status: String,
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    until: Option<String>,
}

impl Policy {
    pub fn bundled(as_of: &str) -> Result<Self, Error> {
        let file: PolicyFile = serde_json::from_str(BUNDLED_POLICY)?;
        let catalog: Catalog = serde_json::from_str(BUNDLED_CATALOG)?;
        Self::from_parts(file, catalog, as_of)
    }

    pub fn load(spec: Option<&str>, as_of: &str) -> Result<Self, Error> {
        match spec {
            None => {
                let local = PathBuf::from(".pqgate/policy.json");
                if local.is_file() {
                    Self::from_path(&local, as_of)
                } else {
                    Self::bundled(as_of)
                }
            }
            Some("nist-2026-12-30") | Some("bundled") => Self::bundled(as_of),
            Some(path) => Self::from_path(Path::new(path), as_of),
        }
    }

    pub fn from_path(path: &Path, as_of: &str) -> Result<Self, Error> {
        let text = fs::read_to_string(path)?;
        if looks_like_catalog(&text) {
            let mut file: PolicyFile = serde_json::from_str(BUNDLED_POLICY)?;
            file.source = format!("NIST catalog loaded from {}", path.display());
            let catalog: Catalog = serde_json::from_str(&text)?;
            return Self::from_parts(file, catalog, as_of);
        }
        let file: PolicyFile = serde_json::from_str(&text)?;
        let catalog = load_catalog_for_policy(path, &file)?;
        Self::from_parts(file, catalog, as_of)
    }

    fn from_parts(file: PolicyFile, catalog: Catalog, as_of: &str) -> Result<Self, Error> {
        validate_date(as_of)?;
        let source = if catalog.dataset.version.is_empty() {
            file.source
        } else {
            format!("{} (catalog {})", file.source, catalog.dataset.version)
        };
        Ok(Self {
            id: file.id,
            source,
            as_of: as_of.to_string(),
            catalog_url: file.catalog_url,
            gate: file.gate,
            rules: file.rules,
            catalog,
        })
    }

    pub fn status_for(&self, rule: &RuleSpec) -> PolicyStatus {
        if rule.hybrid {
            return PolicyStatus::Acceptable;
        }
        let Some(nist) = &rule.nist else {
            return PolicyStatus::Unknown;
        };
        let Some(record) = self
            .catalog
            .records
            .iter()
            .find(|item| item.id == nist.record)
        else {
            return PolicyStatus::Unknown;
        };
        for row in &record.status {
            if !row.uses.iter().any(|usage| usage == &nist.usage) {
                continue;
            }
            if !parameters_match(row.parameters.as_ref(), nist.parameters.as_ref()) {
                continue;
            }
            if let Some(status) = status_on(&row.timeline, &self.as_of) {
                return parse_status(&status);
            }
        }
        PolicyStatus::Unknown
    }

    pub fn blocks(&self, rule: &RuleSpec, status: PolicyStatus, agility: Agility) -> bool {
        if rule.hybrid || agility == Agility::Hybrid || agility == Agility::PostQuantum {
            return false;
        }
        let agility_name = agility_key(agility);
        if self
            .gate
            .block_agility
            .iter()
            .any(|item| item == agility_name)
        {
            return true;
        }
        let status_name = status_key(status);
        if self
            .gate
            .block_statuses
            .iter()
            .any(|item| item == status_name)
        {
            return true;
        }
        status == PolicyStatus::Deprecated
            && rule
                .curve_bits
                .is_some_and(|bits| bits < self.gate.block_deprecated_below_bits)
    }
}

pub fn today() -> String {
    let now = OffsetDateTime::now_utc().date();
    format!(
        "{:04}-{:02}-{:02}",
        now.year(),
        u8::from(now.month()),
        now.day()
    )
}

pub fn parse_role(value: &str) -> Result<Role, Error> {
    match value {
        "key-establishment" => Ok(Role::KeyEstablishment),
        "signature" => Ok(Role::Signature),
        "bulk-cipher" => Ok(Role::BulkCipher),
        "configuration" => Ok(Role::Configuration),
        other => Err(Error::Policy(format!("unknown role {other}"))),
    }
}

pub fn parse_hndl(value: &str) -> Result<Hndl, Error> {
    match value {
        "none" => Ok(Hndl::None),
        "candidate" => Ok(Hndl::Candidate),
        "resistant" => Ok(Hndl::Resistant),
        "follows-key-establishment" => Ok(Hndl::FollowsKeyEstablishment),
        other => Err(Error::Policy(format!("unknown hndl {other}"))),
    }
}

pub fn parse_agility(value: &str) -> Result<Agility, Error> {
    match value {
        "negotiated" => Ok(Agility::Negotiated),
        "hybrid" => Ok(Agility::Hybrid),
        "post-quantum" => Ok(Agility::PostQuantum),
        "hardcoded" => Ok(Agility::Hardcoded),
        "legacy" => Ok(Agility::Legacy),
        other => Err(Error::Policy(format!("unknown agility {other}"))),
    }
}

fn looks_like_catalog(text: &str) -> bool {
    text.contains("\"schema_version\"") && text.contains("\"records\"")
}

fn load_catalog_for_policy(path: &Path, file: &PolicyFile) -> Result<Catalog, Error> {
    if let Some(rel) = &file.catalog {
        let candidate = path.parent().unwrap_or(Path::new(".")).join(rel);
        if candidate.is_file() {
            return Ok(serde_json::from_str(&fs::read_to_string(candidate)?)?);
        }
        let beside = PathBuf::from(rel);
        if beside.is_file() {
            return Ok(serde_json::from_str(&fs::read_to_string(beside)?)?);
        }
    }
    let synced = PathBuf::from(".pqgate/crypto-status.json");
    if synced.is_file() {
        return Ok(serde_json::from_str(&fs::read_to_string(synced)?)?);
    }
    Ok(serde_json::from_str(BUNDLED_CATALOG)?)
}

fn validate_date(value: &str) -> Result<(), Error> {
    let parts: Vec<_> = value.split('-').collect();
    if parts.len() == 3 && parts[0].len() == 4 && parts[1].len() == 2 && parts[2].len() == 2 {
        Ok(())
    } else {
        Err(Error::Policy(format!(
            "as-of date must be YYYY-MM-DD, got {value}"
        )))
    }
}

fn status_on(timeline: &[TimelineEntry], as_of: &str) -> Option<String> {
    for entry in timeline {
        let after_from = entry.from.as_deref().is_none_or(|from| as_of >= from);
        let before_until = entry.until.as_deref().is_none_or(|until| as_of <= until);
        if after_from && before_until {
            return Some(entry.status.clone());
        }
    }
    None
}

fn parse_status(value: &str) -> PolicyStatus {
    match value {
        "acceptable" => PolicyStatus::Acceptable,
        "deprecated" => PolicyStatus::Deprecated,
        "disallowed" => PolicyStatus::Disallowed,
        "legacy-use" => PolicyStatus::LegacyUse,
        _ => PolicyStatus::Unknown,
    }
}

fn parameters_match(row: Option<&Value>, wanted: Option<&Value>) -> bool {
    let Some(wanted) = wanted else {
        return true;
    };
    let Some(row) = row else {
        return false;
    };
    match (row, wanted) {
        (Value::Object(row), Value::Object(wanted)) => wanted
            .iter()
            .all(|(key, want)| row.get(key).is_some_and(|have| value_covers(have, want))),
        _ => row == wanted,
    }
}

fn value_covers(have: &Value, want: &Value) -> bool {
    match (have, want) {
        (Value::Array(have), Value::Array(want)) => want.iter().all(|item| have.contains(item)),
        (Value::Array(have), other) => have.contains(other),
        (Value::Object(have), Value::Object(want)) => {
            if let (Some(gte), Some(want_gte)) = (have.get("gte"), want.get("gte")) {
                return gte == want_gte;
            }
            want.iter()
                .all(|(key, value)| have.get(key).is_some_and(|got| value_covers(got, value)))
        }
        _ => have == want,
    }
}

fn agility_key(agility: Agility) -> &'static str {
    match agility {
        Agility::Negotiated => "negotiated",
        Agility::Hybrid => "hybrid",
        Agility::PostQuantum => "post-quantum",
        Agility::Hardcoded => "hardcoded",
        Agility::Legacy => "legacy",
    }
}

fn status_key(status: PolicyStatus) -> &'static str {
    match status {
        PolicyStatus::Acceptable => "acceptable",
        PolicyStatus::Deprecated => "deprecated",
        PolicyStatus::Disallowed => "disallowed",
        PolicyStatus::LegacyUse => "legacy-use",
        PolicyStatus::Unknown => "unknown",
    }
}
