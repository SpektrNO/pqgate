//! Words the rest of the program uses. `Formatter::pad` is why a column width
//! in a `println!` actually widens.

use crate::error::Error;
use serde::Serialize;
use std::fmt;
use std::io::Write;

/// What the construction is for. Harvest-now-decrypt-later attacks key
/// establishment. A signature is a later forgery problem. A bulk cipher
/// inherits whatever established its key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    KeyEstablishment,
    Signature,
    BulkCipher,
    Configuration,
}

/// Whether recorded ciphertext is exposed if a quantum computer arrives later.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub enum Hndl {
    #[serde(rename = "none")]
    None,
    #[serde(rename = "candidate")]
    Candidate,
    #[serde(rename = "resistant")]
    Resistant,
    #[serde(rename = "follows-key-establishment")]
    FollowsKeyEstablishment,
}

/// Whether a later post-quantum suite can be negotiated without editing this line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Agility {
    Negotiated,
    Hybrid,
    PostQuantum,
    Hardcoded,
    Legacy,
}

/// Lower [`Finding::rank`] is more urgent. The label is what humans read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RankLabel {
    Critical,
    High,
    Medium,
    Low,
    Info,
    Ok,
}

/// NIST transition status for the finding's algorithm on the evaluation date.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyStatus {
    Acceptable,
    Deprecated,
    Disallowed,
    LegacyUse,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub root: String,
    pub path: String,
    pub line: usize,
    pub rule_id: String,
    pub algorithm: String,
    pub role: Role,
    pub hndl: Hndl,
    pub agility: Agility,
    pub rank: u8,
    pub rank_label: RankLabel,
    pub summary: String,
    #[serde(rename = "match")]
    pub matched: String,
    pub occurrence: usize,
    pub policy_status: PolicyStatus,
    pub blocked: bool,
}

impl Finding {
    /// Identity of one blocked line, stable across formatting of the rest of the file.
    /// `occurrence` counts earlier copies of the same rule and match text in that file.
    pub fn fingerprint(&self) -> String {
        format!(
            "{}|{}|{}|{}",
            self.path, self.rule_id, self.matched, self.occurrence
        )
    }
}

#[derive(Serialize)]
pub(crate) struct FindingJson<'a> {
    #[serde(flatten)]
    finding: &'a Finding,
    fingerprint: String,
}

impl Finding {
    fn to_json(&self) -> FindingJson<'_> {
        FindingJson {
            finding: self,
            fingerprint: self.fingerprint(),
        }
    }
}

pub fn write_findings_json(findings: &[Finding], mut writer: impl Write) -> Result<(), Error> {
    let rows: Vec<_> = findings.iter().map(Finding::to_json).collect();
    serde_json::to_writer_pretty(&mut writer, &rows)?;
    writeln!(writer)?;
    Ok(())
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Role::KeyEstablishment => "key-establishment",
            Role::Signature => "signature",
            Role::BulkCipher => "bulk-cipher",
            Role::Configuration => "configuration",
        })
    }
}

impl fmt::Display for Hndl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Hndl::None => "none",
            Hndl::Candidate => "candidate",
            Hndl::Resistant => "resistant",
            Hndl::FollowsKeyEstablishment => "follows-key-establishment",
        })
    }
}

impl fmt::Display for Agility {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Agility::Negotiated => "negotiated",
            Agility::Hybrid => "hybrid",
            Agility::PostQuantum => "post-quantum",
            Agility::Hardcoded => "hardcoded",
            Agility::Legacy => "legacy",
        })
    }
}

impl fmt::Display for RankLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            RankLabel::Critical => "critical",
            RankLabel::High => "high",
            RankLabel::Medium => "medium",
            RankLabel::Low => "low",
            RankLabel::Info => "info",
            RankLabel::Ok => "ok",
        })
    }
}

impl fmt::Display for PolicyStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            PolicyStatus::Acceptable => "acceptable",
            PolicyStatus::Deprecated => "deprecated",
            PolicyStatus::Disallowed => "disallowed",
            PolicyStatus::LegacyUse => "legacy-use",
            PolicyStatus::Unknown => "unknown",
        })
    }
}
