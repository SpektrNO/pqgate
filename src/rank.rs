//! Rank a finding from policy status, agility, harvest class, and shelf life.
//!
//! Disallowed algorithms outrank deprecated ones. A short shelf-life still
//! lowers a remaining classical key establishment that the gate does not yet
//! block. Hybrid and post-quantum constructions stay at the bottom.

use crate::model::{Agility, Hndl, PolicyStatus, RankLabel, Role};
use crate::rules::Rule;

/// Years of confidentiality at which a classical key establishment is a high
/// harvest-now-decrypt-later risk. Unknown shelf-life uses that rank too.
pub const LONG_SHELF_YEARS: i64 = 5;

/// Return `(sort_key, label)`. Lower sort key is more urgent.
pub fn rank(
    rule: &Rule,
    shelf_years: Option<i64>,
    status: PolicyStatus,
    blocked: bool,
) -> (u8, RankLabel) {
    if status == PolicyStatus::Disallowed || rule.agility == Agility::Legacy {
        return (1, RankLabel::Critical);
    }
    if blocked || rule.agility == Agility::Hardcoded || status == PolicyStatus::Deprecated {
        return (2, RankLabel::High);
    }
    if rule.hndl == Hndl::Candidate {
        if shelf_years.is_some_and(|years| years < LONG_SHELF_YEARS) {
            return (6, RankLabel::Low);
        }
        return (3, RankLabel::High);
    }
    if rule.role == Role::Signature {
        return (5, RankLabel::Medium);
    }
    if rule.hndl == Hndl::Resistant || rule.agility == Agility::PostQuantum {
        return (8, RankLabel::Ok);
    }
    (7, RankLabel::Info)
}

#[cfg(test)]
mod tests {
    use super::{rank, LONG_SHELF_YEARS};
    use crate::model::{Agility, Hndl, PolicyStatus, RankLabel, Role};
    use crate::policy::RuleSpec;
    use crate::rules::Rule;
    use fancy_regex::Regex;

    fn sample(role: Role, hndl: Hndl, agility: Agility) -> Rule {
        Rule {
            id: "sample".into(),
            pattern: Regex::new("sample").unwrap(),
            algorithm: "sample".into(),
            role,
            hndl,
            agility,
            summary: "sample".into(),
            curve_bits: None,
            hybrid: agility == Agility::Hybrid,
            spec: RuleSpec {
                id: "sample".into(),
                pattern: "sample".into(),
                algorithm: "sample".into(),
                role: "signature".into(),
                hndl: "none".into(),
                agility: "negotiated".into(),
                summary: "sample".into(),
                curve_bits: None,
                hybrid: false,
                nist: None,
            },
        }
    }

    #[test]
    fn legacy_is_critical() {
        let rule = sample(Role::BulkCipher, Hndl::Candidate, Agility::Legacy);
        assert_eq!(
            rank(&rule, None, PolicyStatus::Disallowed, true),
            (1, RankLabel::Critical)
        );
    }

    #[test]
    fn hardcoded_is_high() {
        let rule = sample(Role::Configuration, Hndl::Candidate, Agility::Hardcoded);
        assert_eq!(
            rank(&rule, None, PolicyStatus::Unknown, true),
            (2, RankLabel::High)
        );
    }

    #[test]
    fn short_shelf_life_lowers_a_classical_key_establishment() {
        let rule = sample(Role::KeyEstablishment, Hndl::Candidate, Agility::Negotiated);
        assert_eq!(
            rank(&rule, Some(1), PolicyStatus::Acceptable, false),
            (6, RankLabel::Low)
        );
        assert_eq!(
            rank(
                &rule,
                Some(LONG_SHELF_YEARS - 1),
                PolicyStatus::Acceptable,
                false
            ),
            (6, RankLabel::Low)
        );
    }

    #[test]
    fn long_or_unknown_shelf_life_raises_a_classical_key_establishment() {
        let rule = sample(Role::KeyEstablishment, Hndl::Candidate, Agility::Negotiated);
        assert_eq!(
            rank(
                &rule,
                Some(LONG_SHELF_YEARS),
                PolicyStatus::Acceptable,
                false
            ),
            (3, RankLabel::High)
        );
        assert_eq!(
            rank(&rule, Some(15), PolicyStatus::Acceptable, false),
            (3, RankLabel::High)
        );
        assert_eq!(
            rank(&rule, None, PolicyStatus::Acceptable, false),
            (3, RankLabel::High)
        );
    }

    #[test]
    fn a_signature_stays_medium_even_when_it_is_post_quantum() {
        let rule = sample(Role::Signature, Hndl::None, Agility::PostQuantum);
        assert_eq!(
            rank(&rule, Some(15), PolicyStatus::Acceptable, false),
            (5, RankLabel::Medium)
        );
    }

    #[test]
    fn hybrid_key_establishment_is_ok() {
        let rule = sample(Role::KeyEstablishment, Hndl::Resistant, Agility::Hybrid);
        assert_eq!(
            rank(&rule, Some(15), PolicyStatus::Acceptable, false),
            (8, RankLabel::Ok)
        );
    }

    #[test]
    fn a_bulk_cipher_that_follows_the_key_is_info() {
        let rule = sample(
            Role::BulkCipher,
            Hndl::FollowsKeyEstablishment,
            Agility::Negotiated,
        );
        assert_eq!(
            rank(&rule, Some(20), PolicyStatus::Acceptable, false),
            (7, RankLabel::Info)
        );
    }

    #[test]
    fn deprecated_short_curve_is_high() {
        let mut rule = sample(Role::Signature, Hndl::None, Agility::Negotiated);
        rule.curve_bits = Some(256);
        assert_eq!(
            rank(&rule, None, PolicyStatus::Deprecated, true),
            (2, RankLabel::High)
        );
    }
}
