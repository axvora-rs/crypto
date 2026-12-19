use std::{collections::BTreeSet, sync::Arc};

use openbao_sdk::{Authenticated, Client, ClientBuilder, OpenBaoConfig, SecretString};

use crate::{
    CryptoPolicy, EncryptedDataKey, KeyExchangeGroup, KeyId, KeyManagementError, SecurityProfile,
};

pub(super) fn validate_key_name(key_id: &KeyId) -> Result<(), KeyManagementError> {
    let name = key_id.as_str();
    if name.is_empty()
        || name.len() > 128
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        || name == "."
        || name == ".."
    {
        return Err(KeyManagementError::InvalidKeyId);
    }
    Ok(())
}

pub(super) fn validate_transport_policy(policy: &CryptoPolicy) -> Result<(), KeyManagementError> {
    policy
        .validate_now()
        .map_err(|_| KeyManagementError::InvalidProviderConfiguration)?;
    #[cfg(not(feature = "rustls-aws-lc"))]
    let default_sdk_groups = [
        KeyExchangeGroup::X25519,
        KeyExchangeGroup::SecP256r1,
        KeyExchangeGroup::SecP384r1,
    ]
    .into_iter()
    .collect::<BTreeSet<_>>();
    #[cfg(feature = "rustls-aws-lc")]
    let default_sdk_groups = [
        KeyExchangeGroup::X25519,
        KeyExchangeGroup::SecP256r1,
        KeyExchangeGroup::SecP384r1,
        KeyExchangeGroup::X25519MlKem768,
        KeyExchangeGroup::SecP256r1MlKem768,
    ]
    .into_iter()
    .collect::<BTreeSet<_>>();
    if !policy.transport.allow_session_resumption
        || !policy.authentication.accepted_trust_domains.is_empty()
        || policy.transport.require_hybrid_key_exchange
        || policy.profile == SecurityProfile::PostQuantumPreferred
        || default_sdk_groups
            .iter()
            .any(|group| !policy.transport.allowed_key_exchange_groups.contains(group))
    {
        return Err(KeyManagementError::UnsupportedOperation);
    }
    Ok(())
}

pub(super) fn build_client(
    config: OpenBaoConfig,
    token: SecretString,
) -> Result<Arc<Client<Authenticated>>, KeyManagementError> {
    // The adapter owns client creation so callers cannot lower the TLS floor
    // after policy validation. The SDK still verifies certificate chains and
    // hostnames and requires HTTPS for credential-bearing requests.
    let config = config.min_tls_version(openbao_sdk::tls::Version::TLS_1_3);
    let client = ClientBuilder::new(config)
        .build()
        .map_err(|_| KeyManagementError::InvalidProviderConfiguration)?
        .try_with_token(token)
        .map_err(|_| KeyManagementError::InvalidProviderConfiguration)?;
    Ok(Arc::new(client))
}

pub(super) fn ciphertext_string(key: &EncryptedDataKey) -> Result<String, KeyManagementError> {
    let ciphertext =
        std::str::from_utf8(key.ciphertext()).map_err(|_| KeyManagementError::InvalidWrappedKey)?;
    if ciphertext.len() > 16 * 1024 || wrapped_version(ciphertext)? != key.key_version() {
        return Err(KeyManagementError::InvalidWrappedKey);
    }
    Ok(ciphertext.to_owned())
}

pub(super) fn wrapped_key(
    key_id: &KeyId,
    ciphertext: Vec<u8>,
) -> Result<EncryptedDataKey, KeyManagementError> {
    let ciphertext = std::str::from_utf8(&ciphertext).map_err(|source| {
        KeyManagementError::provider_failure(source, "validate OpenBao wrapped key")
    })?;
    if ciphertext.len() > 16 * 1024 {
        return Err(KeyManagementError::provider_failure_message(
            "validate OpenBao wrapped key",
            "OpenBao response has unexpected shape",
        ));
    }
    let version = wrapped_version(ciphertext)?;
    EncryptedDataKey::new(key_id.clone(), version, ciphertext.as_bytes().to_vec())
}

pub(super) fn wrapped_version(ciphertext: &str) -> Result<String, KeyManagementError> {
    let version = ciphertext
        .strip_prefix("vault:v")
        .and_then(|value| value.split_once(':').map(|(version, _)| version))
        .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
        .ok_or(KeyManagementError::InvalidWrappedKey)?;
    Ok(version.to_owned())
}
