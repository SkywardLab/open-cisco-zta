// The posture payload builder assembles a wide `json!` object; the macro's
// default expansion budget is too small for it.
#![recursion_limit = "256"]

pub mod config;
pub mod control;
pub mod crypto;
pub mod dataplane;
pub mod net;
pub mod plugins;
