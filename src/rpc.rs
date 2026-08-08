//! DEPRECATED — the MS-GKDI `ISDKey::GetKey` RPC client lives in the
//! [`ms-gkdi`](https://crates.io/crates/ms-gkdi) crate now.
//!
//! This module remains as a re-export shim so 0.1.x callers keep compiling; new code should
//! import from [`ms_gkdi::rpc`] directly.

#![allow(deprecated)]

#[deprecated(since = "0.2.0-dev", note = "moved to the `ms-gkdi` crate")]
pub use ms_gkdi::rpc::*;
