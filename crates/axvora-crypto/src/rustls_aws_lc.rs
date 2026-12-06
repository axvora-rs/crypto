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
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::{PolicyVersion, SecurityProfile, TransportPolicy};
    use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
    use std::io::{Cursor, Read, Write};
    use std::net::{TcpListener as StdTcpListener, TcpStream as StdTcpStream};
    use std::thread;
    use std::time::Duration;

    fn policy(
        groups: &[KeyExchangeGroup],
        required: bool,
    ) -> Result<CryptoPolicy, crate::PolicyError> {
        Ok(CryptoPolicy {
            version: PolicyVersion::new("test")?,
            profile: SecurityProfile::PostQuantumPreferred,
            transport: TransportPolicy {
                minimum_version: TlsVersion::Tls13,
                allowed_key_exchange_groups: groups.iter().copied().collect::<BTreeSet<_>>(),
                require_hybrid_key_exchange: required,
                allow_session_resumption: false,
                allow_early_data: false,
            },
            authentication: crate::AuthenticationPolicy::default(),
            signatures: crate::SignaturePolicy::default(),
            storage: crate::StoragePolicy::default(),
            exceptions: Vec::new(),
        })
    }

    fn identity() -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), rcgen::Error> {
        let key_pair = rcgen::KeyPair::generate()?;
        let params = rcgen::CertificateParams::new(vec!["localhost".to_owned()])?;
        let certificate = params.self_signed(&key_pair)?;
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
        Ok((certificate.into(), private_key))
    }

    fn complete_handshake(
        client: &mut ClientConnection,
        server: &mut ServerConnection,
    ) -> Result<(), String> {
        for _ in 0..16 {
            let mut progressed = false;
            if client.wants_write() {
                let mut wire = Vec::new();
                client
                    .write_tls(&mut wire)
                    .map_err(|error| error.to_string())?;
                if !wire.is_empty() {
                    server
                        .read_tls(&mut Cursor::new(wire))
                        .map_err(|error| error.to_string())?;
                    server
                        .process_new_packets()
                        .map_err(|error| error.to_string())?;
                    progressed = true;
                }
            }
            if server.wants_write() {
                let mut wire = Vec::new();
                server
                    .write_tls(&mut wire)
                    .map_err(|error| error.to_string())?;
                if !wire.is_empty() {
                    client
                        .read_tls(&mut Cursor::new(wire))
                        .map_err(|error| error.to_string())?;
                    client
                        .process_new_packets()
                        .map_err(|error| error.to_string())?;
                    progressed = true;
                }
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok(());
            }
            if !progressed {
                return Err("TLS handshake stopped making progress".to_owned());
            }
        }
        Err("TLS handshake exceeded the in-memory round limit".to_owned())
    }

    fn deliver_server_post_handshake_messages(
        client: &mut ClientConnection,
        server: &mut ServerConnection,
    ) -> Result<(), String> {
        for _ in 0..4 {
            if !server.wants_write() {
                return Ok(());
            }
            let mut wire = Vec::new();
            server
                .write_tls(&mut wire)
                .map_err(|error| error.to_string())?;
            if wire.is_empty() {
                return Ok(());
            }
            client
                .read_tls(&mut Cursor::new(wire))
                .map_err(|error| error.to_string())?;
            client
                .process_new_packets()
                .map_err(|error| error.to_string())?;
        }
        if server.wants_write() {
            return Err("TLS post-handshake messages exceeded the round limit".to_owned());
        }
        Ok(())
    }

    #[test]
    fn provider_keeps_the_configured_groups_in_policy_order() -> Result<(), TlsProviderError> {
        let policy = policy(
            &[KeyExchangeGroup::X25519MlKem768, KeyExchangeGroup::X25519],
            false,
        )
        .map_err(TlsProviderError::Policy)?;
        let provider = configured_provider(&policy)?;
        let names = provider
            .kx_groups
            .iter()
            .map(|group| format!("{:?}", group.name()))
            .collect::<Vec<_>>();
        assert_eq!(names, ["X25519MLKEM768", "X25519"]);
        Ok(())
    }

    #[test]
    fn mandatory_hybrid_policy_rejects_classical_fallback() -> Result<(), TlsProviderError> {
        let policy = policy(
            &[KeyExchangeGroup::X25519MlKem768, KeyExchangeGroup::X25519],
            true,
        )
        .map_err(TlsProviderError::Policy)?;
        assert_eq!(
            validate_policy(&policy),
            Err(TlsProviderError::Policy(
                crate::PolicyError::HybridRequirementConflict
            ))
        );
        Ok(())
    }

    #[test]
    fn unsupported_standardized_group_fails_closed() -> Result<(), TlsProviderError> {
        let policy = policy(&[KeyExchangeGroup::SecP384r1MlKem1024], true)
            .map_err(TlsProviderError::Policy)?;
        assert_eq!(
            configured_provider(&policy).err(),
            Some(TlsProviderError::UnsupportedGroup(
                KeyExchangeGroup::SecP384r1MlKem1024
            ))
        );
        Ok(())
    }

    #[test]
    fn hybrid_policy_allows_resumption_but_rejects_early_data() -> Result<(), TlsProviderError> {
        let mut policy =
            policy(&[KeyExchangeGroup::X25519MlKem768], true).map_err(TlsProviderError::Policy)?;
        policy.transport.allow_session_resumption = true;
        assert!(validate_policy(&policy).is_ok());

        policy.transport.allow_early_data = true;
        assert_eq!(
            validate_policy(&policy),
            Err(TlsProviderError::EarlyDataUnsupported)
        );
        Ok(())
    }

    #[test]
    fn negotiation_record_distinguishes_hybrid_from_resumed_sessions() {
        let full = negotiated_security(
            Some(ProtocolVersion::TLSv1_3),
            Some(rustls::NamedGroup::X25519MLKEM768),
            Some(HandshakeKind::Full),
        );
        assert_eq!(
            full,
            Some(NegotiatedSecurity {
                protocol: "TLS 1.3",
                key_exchange_group: Some("X25519MLKEM768".to_owned()),
                session_resumed: false,
                hybrid_key_exchange: true,
            })
        );

        let resumed = negotiated_security(
            Some(ProtocolVersion::TLSv1_3),
            None,
            Some(HandshakeKind::Resumed),
        );
        assert_eq!(
            resumed,
            Some(NegotiatedSecurity {
                protocol: "TLS 1.3",
                key_exchange_group: None,
                session_resumed: true,
                hybrid_key_exchange: false,
            })
        );
    }

    #[test]
    fn tls13_handshake_negotiates_the_required_hybrid_group()
    -> Result<(), Box<dyn std::error::Error>> {
        for (group, expected_name) in [
            (KeyExchangeGroup::X25519MlKem768, "X25519MLKEM768"),
            (KeyExchangeGroup::SecP256r1MlKem768, "secp256r1MLKEM768"),
        ] {
            let (certificate, private_key) = identity()?;
            let mut roots = RootCertStore::empty();
            roots.add(certificate.clone())?;
            let provider = RustlsAwsLcProvider;
            let policy = policy(&[group], true)?;
            let client_config = provider.client_config(&policy, roots, None)?;
            let server_config =
                provider.server_config(&policy, vec![certificate], private_key, None)?;
            let name = ServerName::try_from("localhost")?.to_owned();
            let mut client = ClientConnection::new(Arc::new(client_config), name)?;
            let mut server = ServerConnection::new(Arc::new(server_config))?;

            complete_handshake(&mut client, &mut server).map_err(std::io::Error::other)?;

            let client_info =
                client_negotiated_security(&client).ok_or("client handshake incomplete")?;
            let server_info =
                server_negotiated_security(&server).ok_or("server handshake incomplete")?;
            assert_eq!(client_info.protocol, "TLS 1.3");
            assert_eq!(
                client_info.key_exchange_group.as_deref(),
                Some(expected_name)
            );
            assert!(client_info.hybrid_key_exchange);
            assert_eq!(client_info, server_info);
        }
        Ok(())
    }

    #[test]
    fn real_loopback_tls_connection_negotiates_and_transfers_data()
    -> Result<(), Box<dyn std::error::Error>> {
        let (certificate, private_key) = identity()?;
        let mut roots = RootCertStore::empty();
        roots.add(certificate.clone())?;
        let provider = RustlsAwsLcProvider;
        let policy = policy(&[KeyExchangeGroup::X25519MlKem768], true)?;
        let client_config = provider.client_config(&policy, roots, None)?;
        let server_config =
            provider.server_config(&policy, vec![certificate], private_key, None)?;
        let listener = StdTcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;

        let server_thread = thread::spawn(move || -> Result<NegotiatedSecurity, String> {
            let (socket, _) = listener.accept().map_err(|error| error.to_string())?;
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .map_err(|error| error.to_string())?;
            let connection = ServerConnection::new(Arc::new(server_config))
                .map_err(|error| error.to_string())?;
            let mut stream = rustls::StreamOwned::new(connection, socket);
            let mut request = [0; 4];
            stream
                .read_exact(&mut request)
                .map_err(|error| error.to_string())?;
            if &request != b"ping" {
                return Err("unexpected loopback request".to_owned());
            }
            stream
                .write_all(b"pong")
                .map_err(|error| error.to_string())?;
            server_negotiated_security(&stream.conn)
                .ok_or_else(|| "server handshake metadata unavailable".to_owned())
        });

        let socket = StdTcpStream::connect(address)?;
        socket.set_read_timeout(Some(Duration::from_secs(5)))?;
        let name = ServerName::try_from("localhost")?.to_owned();
        let connection = ClientConnection::new(Arc::new(client_config), name)?;
        let mut stream = rustls::StreamOwned::new(connection, socket);
        stream.write_all(b"ping")?;
        let mut response = [0; 4];
        stream.read_exact(&mut response)?;
        assert_eq!(&response, b"pong");

        let client_security = client_negotiated_security(&stream.conn)
            .ok_or("client handshake metadata unavailable")?;
        let server_security = server_thread
            .join()
            .map_err(|_| "loopback server thread panicked")?
            .map_err(std::io::Error::other)?;
        assert_eq!(client_security.protocol, "TLS 1.3");
        assert_eq!(
            client_security.key_exchange_group.as_deref(),
            Some("X25519MLKEM768")
        );
        assert!(client_security.hybrid_key_exchange);
        assert_eq!(client_security, server_security);
        Ok(())
    }

    #[test]
    fn tls13_session_resumption_reports_its_fresh_hybrid_key_exchange()
    -> Result<(), Box<dyn std::error::Error>> {
        let (certificate, private_key) = identity()?;
        let mut roots = RootCertStore::empty();
        roots.add(certificate.clone())?;
        let provider = RustlsAwsLcProvider;
        let mut policy = policy(&[KeyExchangeGroup::X25519MlKem768], true)?;
        policy.transport.allow_session_resumption = true;
        let client_config = Arc::new(provider.client_config(&policy, roots, None)?);
        let server_config =
            Arc::new(provider.server_config(&policy, vec![certificate], private_key, None)?);
        let name = ServerName::try_from("localhost")?.to_owned();

        let mut first_client = ClientConnection::new(client_config.clone(), name.clone())?;
        let mut first_server = ServerConnection::new(server_config.clone())?;
        complete_handshake(&mut first_client, &mut first_server).map_err(std::io::Error::other)?;
        let first =
            client_negotiated_security(&first_client).ok_or("first handshake incomplete")?;
        assert!(first.hybrid_key_exchange);
        deliver_server_post_handshake_messages(&mut first_client, &mut first_server)
            .map_err(std::io::Error::other)?;

        let mut resumed_client = ClientConnection::new(client_config, name)?;
        let mut resumed_server = ServerConnection::new(server_config)?;
        complete_handshake(&mut resumed_client, &mut resumed_server)
            .map_err(std::io::Error::other)?;
        let resumed =
            client_negotiated_security(&resumed_client).ok_or("resumed handshake incomplete")?;
        assert!(resumed.session_resumed);
        assert_eq!(
            resumed.key_exchange_group.as_deref(),
            Some("X25519MLKEM768")
        );
        assert!(resumed.hybrid_key_exchange);
        let resumed_server = server_negotiated_security(&resumed_server)
            .ok_or("resumed server handshake incomplete")?;
        assert_eq!(resumed, resumed_server);
        Ok(())
    }

    #[test]
    fn required_hybrid_handshake_fails_against_classical_only_peer()
    -> Result<(), Box<dyn std::error::Error>> {
        let (certificate, private_key) = identity()?;
        let mut roots = RootCertStore::empty();
        roots.add(certificate.clone())?;
        let provider = RustlsAwsLcProvider;
        let required = policy(&[KeyExchangeGroup::X25519MlKem768], true)?;
        let classical = policy(&[KeyExchangeGroup::X25519], false)?;
        let client_config = provider.client_config(&required, roots, None)?;
        let server_config =
            provider.server_config(&classical, vec![certificate], private_key, None)?;
        let name = ServerName::try_from("localhost")?.to_owned();
        let mut client = ClientConnection::new(Arc::new(client_config), name)?;
        let mut server = ServerConnection::new(Arc::new(server_config))?;

        assert!(complete_handshake(&mut client, &mut server).is_err());
        Ok(())
    }

    #[test]
    fn tls_client_rejects_an_untrusted_certificate() -> Result<(), Box<dyn std::error::Error>> {
        let (certificate, private_key) = identity()?;
        let provider = RustlsAwsLcProvider;
        let policy = policy(&[KeyExchangeGroup::X25519MlKem768], true)?;
        let client_config = provider.client_config(&policy, RootCertStore::empty(), None)?;
        let server_config =
            provider.server_config(&policy, vec![certificate], private_key, None)?;
        let name = ServerName::try_from("localhost")?.to_owned();
        let mut client = ClientConnection::new(Arc::new(client_config), name)?;
        let mut server = ServerConnection::new(Arc::new(server_config))?;

        assert!(complete_handshake(&mut client, &mut server).is_err());
        Ok(())
    }

    #[test]
    fn tls_client_rejects_a_hostname_mismatch() -> Result<(), Box<dyn std::error::Error>> {
        let (certificate, private_key) = identity()?;
        let mut roots = RootCertStore::empty();
        roots.add(certificate.clone())?;
        let provider = RustlsAwsLcProvider;
        let policy = policy(&[KeyExchangeGroup::X25519MlKem768], true)?;
        let client_config = provider.client_config(&policy, roots, None)?;
        let server_config =
            provider.server_config(&policy, vec![certificate], private_key, None)?;
        let name = ServerName::try_from("wrong-host.example")?.to_owned();
        let mut client = ClientConnection::new(Arc::new(client_config), name)?;
        let mut server = ServerConnection::new(Arc::new(server_config))?;

        assert!(complete_handshake(&mut client, &mut server).is_err());
        Ok(())
    }

    #[test]
    fn mutual_tls_validates_the_client_certificate() -> Result<(), Box<dyn std::error::Error>> {
        let (server_certificate, server_key) = identity()?;
        let (client_certificate, client_key) = identity()?;
        let mut server_roots = RootCertStore::empty();
        server_roots.add(server_certificate.clone())?;
        let mut client_roots = RootCertStore::empty();
        client_roots.add(client_certificate.clone())?;
        let provider = RustlsAwsLcProvider;
        let mut policy = policy(&[KeyExchangeGroup::X25519MlKem768], true)?;
        policy.authentication.require_peer_certificate = true;
        let verifier_provider = Arc::new(configured_provider(&policy)?);
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(client_roots),
            verifier_provider,
        )
        .build()?;
        let client_config = provider.client_config(
            &policy,
            server_roots,
            Some((vec![client_certificate], client_key)),
        )?;
        let server_config = provider.server_config(
            &policy,
            vec![server_certificate],
            server_key,
            Some(verifier),
        )?;
        let name = ServerName::try_from("localhost")?.to_owned();
        let mut client = ClientConnection::new(Arc::new(client_config), name)?;
        let mut server = ServerConnection::new(Arc::new(server_config))?;

        complete_handshake(&mut client, &mut server).map_err(std::io::Error::other)?;
        assert!(
            client
                .peer_certificates()
                .is_some_and(|certificates| !certificates.is_empty())
        );
        assert!(
            server
                .peer_certificates()
                .is_some_and(|certificates| !certificates.is_empty())
        );
        Ok(())
    }

    #[test]
    fn authentication_policy_cannot_be_ignored_by_provider_configuration()
    -> Result<(), Box<dyn std::error::Error>> {
        let (certificate, private_key) = identity()?;
        let provider = RustlsAwsLcProvider;
        let mut policy = policy(&[KeyExchangeGroup::X25519MlKem768], true)?;
        policy.authentication.require_peer_certificate = true;
        let mut roots = RootCertStore::empty();
        roots.add(certificate.clone())?;

        assert_eq!(
            provider.client_config(&policy, roots, None).err(),
            Some(TlsProviderError::MissingClientIdentity)
        );
        assert_eq!(
            provider
                .server_config(
                    &policy,
                    vec![certificate.clone()],
                    private_key.clone_key(),
                    None
                )
                .err(),
            Some(TlsProviderError::MissingClientVerifier)
        );

        policy.authentication.require_peer_certificate = false;
        policy
            .authentication
            .accepted_trust_domains
            .insert("example.test".to_owned());
        assert_eq!(
            provider
                .server_config(&policy, vec![certificate], private_key, None)
                .err(),
            Some(TlsProviderError::TrustDomainValidationUnsupported)
        );
        Ok(())
    }
}
