//! OpenBao Transit adapter for enveloped data keys.
//!
//! The data and administrative adapters accept separate authenticated SDK
//! clients so deployments can assign different OpenBao policies and tokens.
//! Key provisioning remains an operator-owned bootstrap operation.

mod client;
#[cfg(test)]
use crate::{
    CryptoPolicy, EncryptedDataKey, EncryptionContext, KeyExchangeGroup, KeyId, KeyManagementError,
    SecurityProfile,
};
#[cfg(test)]
use client::{ciphertext_string, validate_key_name, validate_transport_policy, wrapped_version};
#[cfg(test)]
use std::collections::BTreeSet;
mod data_key;
mod key_admin;

pub use data_key::OpenBaoTransitDataKeyProvider;
pub use key_admin::OpenBaoTransitKeyAdmin;
#[cfg(test)]
#[path = "openbao_transit_tests.rs"]
mod tests;
