//! Internal submodules for the Antigravity binary bypass.
//!
//! Public callers should import from `crate::ag_patch`, which re-exports the stable API.

pub(crate) mod fs;
pub(crate) mod orchestrate;
pub(crate) mod signatures;
pub(crate) mod status;
pub(crate) mod targets;
