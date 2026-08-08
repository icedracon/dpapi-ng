//! DEPRECATED — the MS-GKDI structures, tree walk and KDF context live in the
//! [`ms-gkdi`](https://crates.io/crates/ms-gkdi) crate now.
//!
//! This module remains as a re-export shim so 0.1.x callers keep compiling; new code should
//! import from [`ms_gkdi::gkdi`] directly. The shim will be dropped in a future 0.2.x once
//! downstream users have migrated (a hard delete would yank the 0.1 API mid-flight).
//!
//! Note that `KeyIdentifier::parse` and `compute_l2_key` now return `ms_gkdi::GkdiError`,
//! which converts into [`crate::DpapiError`] via `From` — `?` at the call site keeps working
//! unchanged.

#![allow(deprecated)]

#[deprecated(since = "0.2.0-dev", note = "moved to the `ms-gkdi` crate")]
pub use ms_gkdi::gkdi::*;
