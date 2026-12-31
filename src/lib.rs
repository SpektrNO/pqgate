//! pqgate scans source trees for cryptographic constructions and fails a
//! check when a change introduces a configuration the active policy blocks.
//!
//! Detection rules and NIST transition dates live in a versioned policy.
//! `pqgate sync` refreshes that policy when a new catalog is published.

pub mod ast;
pub mod error;
pub mod extract;
pub mod gate;
pub mod model;
pub mod policy;
pub mod rank;
pub mod report;
pub mod rules;
pub mod scan;
pub mod sync;

pub use error::Error;
pub use gate::{is_blocked, load_baseline, new_blocked, write_baseline};
pub use model::{write_findings_json, Agility, Finding, Hndl, PolicyStatus, RankLabel, Role};
pub use policy::Policy;
pub use rules::{compile_rules, Rule};
pub use scan::{scan_paths, scan_with_policy};
pub use sync::sync_policy;
