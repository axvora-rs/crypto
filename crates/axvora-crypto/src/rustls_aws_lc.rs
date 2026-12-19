//! Rustls transport configuration backed by AWS-LC-RS.

use std::sync::Arc;

use rustls::{
    ClientConfig, ClientConnection, HandshakeKind, ProtocolVersion, RootCertStore, ServerConfig,
    crypto::CryptoProvider,
    pki_types::{CertificateDer, PrivateKeyDer},
    server::ServerConnection,
    server::danger::ClientCertVerifier,
};

use crate::{CryptoPolicy, KeyExchangeGroup, PolicyError, TlsVersion};

/// Rustls AWS-LC-RS adapter. The provider follows the application's policy;
/// certificate and hostname validation remain enabled by rustls.
#[derive(Clone, Copy, Debug, Default)]
pub struct RustlsAwsLcProvider;

/// Security properties observed after a TLS handshake.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NegotiatedSecurity {
    pub protocol: &'static str,
    /// `None` means the provider did not report a key-exchange group. Never
    /// infer post-quantum confidentiality from a prior full handshake.
    pub key_exchange_group: Option<String>,
    pub session_resumed: bool,
    pub hybrid_key_exchange: bool,
}

/// Returns the negotiated properties once the client handshake has completed.
pub fn client_negotiated_security(connection: &ClientConnection) -> Option<NegotiatedSecurity> {
    negotiated_security(
        connection.protocol_version(),
        connection
            .negotiated_key_exchange_group()
            .map(|group| group.name()),
        connection.handshake_kind(),
    )
}

/// Returns the negotiated properties once the server handshake has completed.
pub fn server_negotiated_security(connection: &ServerConnection) -> Option<NegotiatedSecurity> {
    negotiated_security(
        connection.protocol_version(),
        connection
            .negotiated_key_exchange_group()
            .map(|group| group.name()),
        connection.handshake_kind(),
    )
}

fn negotiated_security(
    protocol: Option<ProtocolVersion>,
    group: Option<rustls::NamedGroup>,
    handshake: Option<HandshakeKind>,
) -> Option<NegotiatedSecurity> {
    let protocol = match protocol? {
        ProtocolVersion::TLSv1_3 => "TLS 1.3",
        ProtocolVersion::TLSv1_2 => "TLS 1.2",
        _ => return None,
    };
    let hybrid_key_exchange = matches!(
        group,
        Some(rustls::NamedGroup::X25519MLKEM768 | rustls::NamedGroup::secp256r1MLKEM768)
    );
    let group_name = group.map(|value| format!("{value:?}"));
    Some(NegotiatedSecurity {
        protocol,
        key_exchange_group: group_name,
        session_resumed: handshake == Some(HandshakeKind::Resumed),
        hybrid_key_exchange,
    })
}

impl RustlsAwsLcProvider {
    /// Builds a client config that validates server chains against `roots`.
    pub fn client_config(
        &self,
        policy: &CryptoPolicy,
        roots: RootCertStore,
        client_identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
    ) -> Result<ClientConfig, TlsProviderError> {
        validate_policy(policy)?;
        validate_trust_domains(policy)?;
        if policy.authentication.require_peer_certificate && client_identity.is_none() {
            return Err(TlsProviderError::MissingClientIdentity);
        }
        let provider = configured_provider(policy)?;
        let builder = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(protocol_versions(policy.transport.minimum_version)?)
            .map_err(|_| TlsProviderError::InvalidPolicy)?
            .with_root_certificates(roots);
        let mut config = match client_identity {
            Some((certificates, key)) => builder
                .with_client_auth_cert(certificates, key)
                .map_err(|_| TlsProviderError::InvalidIdentity)?,
            None => builder.with_no_client_auth(),
        };
        config.enable_early_data = false;
        if !policy.transport.allow_session_resumption {
            config.resumption = rustls::client::Resumption::disabled();
        }
        Ok(config)
    }

    /// Builds a server config. Supplying a client verifier enables mTLS;
    /// omitting it leaves server authentication enabled without requiring
    /// client certificates.
    pub fn server_config(
        &self,
        policy: &CryptoPolicy,
        certificates: Vec<CertificateDer<'static>>,
        private_key: PrivateKeyDer<'static>,
        client_verifier: Option<Arc<dyn ClientCertVerifier>>,
    ) -> Result<ServerConfig, TlsProviderError> {
        validate_policy(policy)?;
        validate_trust_domains(policy)?;
        if policy.authentication.require_peer_certificate && client_verifier.is_none() {
            return Err(TlsProviderError::MissingClientVerifier);
        }
        let provider = configured_provider(policy)?;
        let builder = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(protocol_versions(policy.transport.minimum_version)?)
            .map_err(|_| TlsProviderError::InvalidPolicy)?;
        let builder = match client_verifier {
            Some(verifier) => builder.with_client_cert_verifier(verifier),
            None => builder.with_no_client_auth(),
        };
        let mut config = builder
            .with_single_cert(certificates, private_key)
            .map_err(|_| TlsProviderError::InvalidIdentity)?;
        config.max_early_data_size = 0;
        config.send_half_rtt_data = false;
        if !policy.transport.allow_session_resumption {
            config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
            config.send_tls13_tickets = 0;
        }
        Ok(config)
    }
}

fn validate_policy(policy: &CryptoPolicy) -> Result<(), TlsProviderError> {
    policy.validate().map_err(TlsProviderError::Policy)?;
    if policy.transport.allow_early_data {
        return Err(TlsProviderError::EarlyDataUnsupported);
    }
    Ok(())
}

fn validate_trust_domains(policy: &CryptoPolicy) -> Result<(), TlsProviderError> {
    if !policy.authentication.accepted_trust_domains.is_empty() {
        return Err(TlsProviderError::TrustDomainValidationUnsupported);
    }
    Ok(())
}

fn configured_provider(policy: &CryptoPolicy) -> Result<CryptoProvider, TlsProviderError> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = policy
        .transport
        .allowed_key_exchange_groups
        .iter()
        .map(|group| match group {
            KeyExchangeGroup::X25519MlKem768 => {
                Ok(rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768)
            }
            KeyExchangeGroup::SecP256r1MlKem768 => {
                Ok(rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768)
            }
            KeyExchangeGroup::SecP384r1MlKem1024 => Err(TlsProviderError::UnsupportedGroup(*group)),
            KeyExchangeGroup::X25519 => Ok(rustls::crypto::aws_lc_rs::kx_group::X25519),
            KeyExchangeGroup::SecP256r1 => Ok(rustls::crypto::aws_lc_rs::kx_group::SECP256R1),
            KeyExchangeGroup::SecP384r1 => Ok(rustls::crypto::aws_lc_rs::kx_group::SECP384R1),
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(provider)
}

fn protocol_versions(
    minimum: TlsVersion,
) -> Result<&'static [&'static rustls::SupportedProtocolVersion], TlsProviderError> {
    match minimum {
        TlsVersion::Tls13 => Ok(TLS13_ONLY),
        TlsVersion::Tls12 => Ok(TLS12_AND_13),
    }
}

const TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
const TLS12_AND_13: &[&rustls::SupportedProtocolVersion] =
    &[&rustls::version::TLS13, &rustls::version::TLS12];

/// Safe error categories that do not expose certificate or key data.
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum TlsProviderError {
    #[error("crypto policy is invalid")]
    InvalidPolicy,
    #[error("crypto policy validation failed: {0}")]
    Policy(PolicyError),
    #[error("the selected standardized key exchange group is not supported by this rustls version")]
    UnsupportedGroup(KeyExchangeGroup),
    #[error("TLS early data is not supported by this provider")]
    EarlyDataUnsupported,
    #[error("policy requires mutual TLS but no client certificate was configured")]
    MissingClientIdentity,
    #[error("policy requires mutual TLS but no client certificate verifier was configured")]
    MissingClientVerifier,
    #[error("this provider cannot enforce configured workload identity trust domains")]
    TrustDomainValidationUnsupported,
    #[error("the configured certificate or private key could not be used")]
    InvalidIdentity,
}

#[cfg(test)]
#[path = "rustls_aws_lc_tests.rs"]
mod tests;
