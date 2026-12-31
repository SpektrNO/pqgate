//! Table, SARIF, and CycloneDX CBOM output for a scan.

use crate::error::Error;
use crate::model::{write_findings_json, Finding};
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::{self, Write};

pub fn print_table(findings: &[Finding]) {
    if findings.is_empty() {
        println!("no cryptographic findings");
        return;
    }
    println!(
        "{:<10} {:<12} {:<26} {:<14} where",
        "rank", "status", "hndl", "agility"
    );
    for finding in findings {
        let where_ = format!("{}:{} {}", finding.path, finding.line, finding.matched);
        println!(
            "{:<10} {:<12} {:<26} {:<14} {}",
            finding.rank_label, finding.policy_status, finding.hndl, finding.agility, where_
        );
        println!("           {}", finding.summary);
    }
}

pub fn print_summary(findings: &[Finding]) {
    let mut by_root: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
    for finding in findings {
        by_root
            .entry(finding.root.as_str())
            .or_default()
            .push(finding);
    }
    println!();
    println!(
        "{:<40} {:>8} {:>10} {:>8}",
        "repository", "findings", "hndl-high", "blocked"
    );
    for (root, group) in by_root {
        let hndl_high = group
            .iter()
            .filter(|item| {
                item.hndl == crate::model::Hndl::Candidate
                    && item.rank_label == crate::model::RankLabel::High
            })
            .count();
        let blocked = group.iter().filter(|item| item.blocked).count();
        println!("{root:<40} {:>8} {hndl_high:>10} {blocked:>8}", group.len());
    }
}

pub fn write_sarif(findings: &[Finding], mut writer: impl Write) -> Result<(), Error> {
    #[derive(Serialize)]
    struct Sarif<'a> {
        version: &'static str,
        runs: Vec<Run<'a>>,
    }
    #[derive(Serialize)]
    struct Run<'a> {
        tool: Tool,
        results: Vec<SarifResult<'a>>,
    }
    #[derive(Serialize)]
    struct Tool {
        driver: Driver,
    }
    #[derive(Serialize)]
    struct Driver {
        name: &'static str,
        information_uri: &'static str,
    }
    #[derive(Serialize)]
    struct SarifResult<'a> {
        #[serde(rename = "ruleId")]
        rule_id: &'a str,
        level: &'static str,
        message: Message<'a>,
        locations: Vec<Location<'a>>,
    }
    #[derive(Serialize)]
    struct Message<'a> {
        text: &'a str,
    }
    #[derive(Serialize)]
    struct Location<'a> {
        #[serde(rename = "physicalLocation")]
        physical_location: Physical<'a>,
    }
    #[derive(Serialize)]
    struct Physical<'a> {
        #[serde(rename = "artifactLocation")]
        artifact_location: Artifact<'a>,
        region: Region,
    }
    #[derive(Serialize)]
    struct Artifact<'a> {
        uri: &'a str,
    }
    #[derive(Serialize)]
    struct Region {
        #[serde(rename = "startLine")]
        start_line: usize,
    }

    let results = findings
        .iter()
        .map(|finding| SarifResult {
            rule_id: &finding.rule_id,
            level: if finding.blocked { "error" } else { "warning" },
            message: Message {
                text: &finding.summary,
            },
            locations: vec![Location {
                physical_location: Physical {
                    artifact_location: Artifact { uri: &finding.path },
                    region: Region {
                        start_line: finding.line,
                    },
                },
            }],
        })
        .collect();
    let doc = Sarif {
        version: "2.1.0",
        runs: vec![Run {
            tool: Tool {
                driver: Driver {
                    name: "pqgate",
                    information_uri: "https://csrc.nist.gov/projects/crypto-transitions/timelines",
                },
            },
            results,
        }],
    };
    serde_json::to_writer_pretty(&mut writer, &doc)?;
    writeln!(writer)?;
    Ok(())
}

pub fn write_cbom(findings: &[Finding], mut writer: impl Write) -> Result<(), Error> {
    #[derive(Serialize)]
    struct Bom<'a> {
        #[serde(rename = "bomFormat")]
        bom_format: &'static str,
        #[serde(rename = "specVersion")]
        spec_version: &'static str,
        components: Vec<Component<'a>>,
    }
    #[derive(Serialize)]
    struct Component<'a> {
        #[serde(rename = "type")]
        kind: &'static str,
        name: &'a str,
        version: &'a str,
        properties: Vec<Property<'a>>,
    }
    #[derive(Serialize)]
    struct Property<'a> {
        name: &'a str,
        value: String,
    }

    let components = findings
        .iter()
        .map(|finding| Component {
            kind: "cryptographic-asset",
            name: &finding.algorithm,
            version: &finding.rule_id,
            properties: vec![
                Property {
                    name: "pqgate:path",
                    value: format!("{}:{}", finding.path, finding.line),
                },
                Property {
                    name: "pqgate:status",
                    value: finding.policy_status.to_string(),
                },
                Property {
                    name: "pqgate:blocked",
                    value: finding.blocked.to_string(),
                },
            ],
        })
        .collect();
    let bom = Bom {
        bom_format: "CycloneDX",
        spec_version: "1.6",
        components,
    };
    serde_json::to_writer_pretty(&mut writer, &bom)?;
    writeln!(writer)?;
    Ok(())
}

pub fn write_json(findings: &[Finding]) -> Result<(), Error> {
    write_findings_json(findings, io::stdout())
}
