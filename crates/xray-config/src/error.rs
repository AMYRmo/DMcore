//! Error types for the `xray-config` crate (DMcore 0.11.0 rewrite).
//!
//! The parser itself reports through [`Diagnostic`] values collected in
//! [`ConfigParseError`](crate::ConfigParseError); the types here are for
//! failures that are not tied to one JSON document: geodata loading and
//! profile import. Geodata errors are defined in [`crate::geodata`]; import
//! errors in [`crate::profile_import`].

use thiserror::Error;

/// A failure to load or validate a whole config document that is not a
/// field-level diagnostic (currently unused by the parser, kept for
/// callers that need a plain error type).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConfigError {
    #[error("config is not valid JSON: {0}")]
    InvalidJson(String),
    #[error("config is not a JSON object")]
    NotAnObject,
    #[error("geodata error: {0}")]
    Geodata(String),
    #[error("{0}")]
    Other(String),
}
