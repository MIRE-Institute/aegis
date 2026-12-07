//! TLS 1.3 with the rustls aws-lc-rs provider.
//!
//! The only key-exchange group offered is X25519MLKEM768. The only handshake
//! signature scheme accepted is ML-DSA-65. A peer certificate must match a
//! pin. This module does not invent a handshake.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, Error, ServerConfig, SignatureScheme,
};

use crate::identity::Identity;
use crate::NetError;

pub fn provider() -> Result<Arc<rustls::crypto::CryptoProvider>, NetError> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    provider.cipher_suites = vec![
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    Ok(Arc::new(provider))
}

pub fn server_config(
    identity: &Identity,
    pins: Vec<Vec<u8>>,
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> Result<ServerConfig, NetError> {
    let verifier = Arc::new(PinnedClient {
        provider: provider.clone(),
        pins,
        subjects: Vec::new(),
    });
    ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| NetError::Tls(err.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![CertificateDer::from(identity.cert_der().to_vec())],
            identity_key(identity)?,
        )
        .map_err(|err| NetError::Tls(err.to_string()))
}

pub fn client_config(
    identity: &Identity,
    expected_cert: Vec<u8>,
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> Result<ClientConfig, NetError> {
    let verifier = Arc::new(PinnedServer {
        provider: provider.clone(),
        expected_cert,
    });
    ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| NetError::Tls(err.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(
            vec![CertificateDer::from(identity.cert_der().to_vec())],
            identity_key(identity)?,
        )
        .map_err(|err| NetError::Tls(err.to_string()))
}

pub fn require_hybrid(
    group: Option<&dyn rustls::crypto::SupportedKxGroup>,
) -> Result<(), NetError> {
    match group {
        Some(group) if group.name() == rustls::NamedGroup::X25519MLKEM768 => Ok(()),
        _ => Err(NetError::Msg("connection did not negotiate X25519MLKEM768")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_provider_does_not_offer_a_classical_group_or_tls12() {
        let provider = provider().unwrap();
        assert_eq!(provider.kx_groups.len(), 1);
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
        assert!(provider.cipher_suites.iter().all(|suite| {
            matches!(
                suite.suite(),
                rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                    | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
            )
        }));
        assert!(require_hybrid(Some(provider.kx_groups[0])).is_ok());
        assert!(require_hybrid(None).is_err());
    }
}

fn identity_key(identity: &Identity) -> Result<PrivateKeyDer<'static>, NetError> {
    Ok(PrivateKeyDer::Pkcs8(identity.key_der().to_vec().into()))
}

#[derive(Debug)]
struct PinnedServer {
    provider: Arc<rustls::crypto::CryptoProvider>,
    expected_cert: Vec<u8>,
}

impl ServerCertVerifier for PinnedServer {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if !intermediates.is_empty() {
            return Err(Error::General("intermediates are not accepted".into()));
        }
        if end_entity.as_ref() != self.expected_cert.as_slice() {
            return Err(Error::General("server certificate is not pinned".into()));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.2 is not accepted".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ML_DSA_65]
    }
}

#[derive(Debug)]
struct PinnedClient {
    provider: Arc<rustls::crypto::CryptoProvider>,
    pins: Vec<Vec<u8>>,
    subjects: Vec<DistinguishedName>,
}

impl ClientCertVerifier for PinnedClient {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.subjects
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        if !intermediates.is_empty() {
            return Err(Error::General("intermediates are not accepted".into()));
        }
        if self
            .pins
            .iter()
            .any(|pin| pin.as_slice() == end_entity.as_ref())
        {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(Error::General("client certificate is not pinned".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.2 is not accepted".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ML_DSA_65]
    }
}
