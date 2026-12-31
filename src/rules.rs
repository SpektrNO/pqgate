//! Detection rules compiled from the active policy.
//!
//! Specific patterns stay before general ones. The scanner drops a match that
//! sits inside a longer match, so `X25519MLKEM768` is the hybrid rule and not
//! also a bare `X25519`.

use crate::error::Error;
use crate::model::{Agility, Hndl, PolicyStatus, Role};
use crate::policy::{parse_agility, parse_hndl, parse_role, Policy, RuleSpec};
use fancy_regex::Regex;

pub struct Rule {
    pub id: String,
    pub(crate) pattern: Regex,
    pub algorithm: String,
    pub role: Role,
    pub hndl: Hndl,
    pub agility: Agility,
    pub summary: String,
    pub curve_bits: Option<u32>,
    pub hybrid: bool,
    pub spec: RuleSpec,
}

pub fn compile_rules(policy: &Policy) -> Result<Vec<Rule>, Error> {
    policy.rules.iter().map(compile_rule).collect()
}

fn compile_rule(spec: &RuleSpec) -> Result<Rule, Error> {
    let mut flagged = String::from("(?i)");
    flagged.push_str(&spec.pattern);
    let pattern = Regex::new(&flagged)
        .map_err(|err| Error::Policy(format!("rule {} has an invalid pattern: {err}", spec.id)))?;
    Ok(Rule {
        id: spec.id.clone(),
        pattern,
        algorithm: spec.algorithm.clone(),
        role: parse_role(&spec.role)?,
        hndl: parse_hndl(&spec.hndl)?,
        agility: parse_agility(&spec.agility)?,
        summary: spec.summary.clone(),
        curve_bits: spec.curve_bits,
        hybrid: spec.hybrid,
        spec: spec.clone(),
    })
}

pub fn rule_status(policy: &Policy, rule: &Rule) -> PolicyStatus {
    policy.status_for(&rule.spec)
}
