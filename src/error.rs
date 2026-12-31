//! Library functions return this instead of panicking on a bad path, policy, or baseline.

use std::fmt;
use std::path::PathBuf;

/// Failures a caller can report. Panics are reserved for broken built-in rules.
#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Json(serde_json::Error),
    BaselineMissing(PathBuf),
    Policy(String),
    Sync(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(err) => write!(f, "{err}"),
            Error::Json(err) => write!(f, "invalid JSON: {err}"),
            Error::BaselineMissing(path) => write!(
                f,
                "baseline not found: {}. Create one with `pqgate baseline` and commit it before the gate runs.",
                path.display()
            ),
            Error::Policy(message) => write!(f, "{message}"),
            Error::Sync(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(err) => Some(err),
            Error::Json(err) => Some(err),
            Error::BaselineMissing(_) | Error::Policy(_) | Error::Sync(_) => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(value: std::io::Error) -> Self {
        Error::Io(value)
    }
}

impl From<serde_json::Error> for Error {
    fn from(value: serde_json::Error) -> Self {
        Error::Json(value)
    }
}
