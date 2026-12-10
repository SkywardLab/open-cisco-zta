//! Command implementations, grouped by task area.
//!
//! `main.rs` only parses arguments and dispatches here; each submodule owns one
//! workflow so that a change to (say) ACME cannot disturb the dataplane.

pub(crate) mod acme;
pub(crate) mod auth;
pub(crate) mod diag;
pub(crate) mod enrollment;
pub(crate) mod policy;
pub(crate) mod run;
pub(crate) mod tpm;
