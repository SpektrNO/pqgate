//! Compare a scan with a baseline and report new blocked configurations.
//!
//! A finding is blocked when the active policy says so: disallowed status,
//! a deprecated curve shorter than 384 bits, or hardcoded / legacy agility.
//! In strict mode, a high harvest-now-decrypt-later candidate is blocked too.
//! The baseline file is JSON: `{ "fingerprints": [...] }`, sorted.

use crate::error::Error;
use crate::model::{Finding, Hndl, RankLabel};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

#[derive(Debug, Serialize, Deserialize)]
struct BaselineFile {
    fingerprints: Vec<String>,
}

pub fn is_blocked(finding: &Finding, strict_hndl: bool) -> bool {
    if finding.blocked {
        return true;
    }
    strict_hndl && finding.hndl == Hndl::Candidate && finding.rank_label == RankLabel::High
}

pub fn write_baseline(
    path: &Path,
    findings: &[Finding],
    strict_hndl: bool,
) -> Result<usize, Error> {
    let mut fingerprints: Vec<String> = findings
        .iter()
        .filter(|finding| is_blocked(finding, strict_hndl))
        .map(Finding::fingerprint)
        .collect();
    fingerprints.sort();
    fingerprints.dedup();
    let body = BaselineFile {
        fingerprints: fingerprints.clone(),
    };
    fs::write(path, serde_json::to_string_pretty(&body)? + "\n")?;
    Ok(fingerprints.len())
}

pub fn load_baseline(path: &Path) -> Result<HashSet<String>, Error> {
    if !path.is_file() {
        return Err(Error::BaselineMissing(path.to_path_buf()));
    }
    let data: BaselineFile = serde_json::from_str(&fs::read_to_string(path)?)?;
    Ok(data.fingerprints.into_iter().collect())
}

pub fn new_blocked(
    findings: &[Finding],
    baseline: &HashSet<String>,
    strict_hndl: bool,
) -> Vec<Finding> {
    findings
        .iter()
        .filter(|finding| {
            is_blocked(finding, strict_hndl) && !baseline.contains(&finding.fingerprint())
        })
        .cloned()
        .collect()
}
