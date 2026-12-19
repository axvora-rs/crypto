//! Crypto-agility contracts and inventory for AXVORA applications.
//!
//! This crate does not implement cryptographic primitives. Provider adapters
//! are opt-in and must satisfy the policy selected by the application.

#[cfg(feature = "rustls-aws-lc")]
pub mod rustls_aws_lc;

#[cfg(feature = "openbao-transit")]
pub mod openbao_transit;

#[cfg(feature = "envelope-age")]
pub mod envelope;

#[cfg(feature = "ml-dsa")]
pub mod ml_dsa;

pub mod migration;

pub mod spiffe;

#[cfg(any(feature = "key-reference-sqlite", feature = "key-reference-postgres"))]
pub mod key_reference_store;

mod encryption;
mod inventory;
mod key_management;
mod policy;

pub use encryption::*;
pub use inventory::*;
pub use key_management::*;
pub use policy::*;

#[cfg(test)]
mod tests;
