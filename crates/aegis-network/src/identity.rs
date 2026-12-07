//! Transport identity.
//!
//! The TLS certificate key is the aws-lc ML-DSA-65 key rustls can load.
//! A separate fips204 ML-DSA-65 key signs the TLS exporter. Neither key is an
//! account vault. The peer id is the dual commitment of the fips204 public key.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use aegis_crypto::{commit, verify, MlDsaKey};
use aegis_primitives::{domain, AlgorithmId, HashPair};
use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose, PKCS_ML_DSA_65};
use zeroize::Zeroizing;

use crate::NetError;

pub const ML_DSA_PK_LEN: usize = 1952;
pub const ML_DSA_SIG_LEN: usize = 3309;
pub const EXPORTER_LABEL: &[u8] = b"aegis-devnet-peer-v1";
pub const EXPORTER_LEN: usize = 32;

pub struct Identity {
    sign: MlDsaKey,
    cert_der: Vec<u8>,
    key_der: Zeroizing<Vec<u8>>,
    id: HashPair,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("peer_id", &self.id)
            .field("cert_len", &self.cert_der.len())
            .finish()
    }
}

impl Identity {
    pub fn peer_id(&self) -> HashPair {
        self.id
    }

    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    pub fn key_der(&self) -> &[u8] {
        &self.key_der
    }

    pub fn sign_binding(&self, exporter: &[u8], cert: &[u8]) -> Result<Vec<u8>, NetError> {
        self.sign
            .sign(&binding_message(exporter, cert))
            .map_err(|err| NetError::Crypto(err.to_string()))
    }

    pub fn public_key(&self) -> &[u8] {
        self.sign.public_key()
    }
}

pub fn ensure_identity(home: &Path) -> Result<Identity, NetError> {
    let seed_path = home.join("peer.seed");
    let cert_path = cert_path(home);
    let key_path = home.join("peer.key.der");
    if seed_path.exists() && cert_path.exists() && key_path.exists() {
        let seed = read_seed(&seed_path)?;
        let sign = MlDsaKey::from_seed(seed).map_err(|err| NetError::Crypto(err.to_string()))?;
        let cert_der = fs::read(&cert_path)?;
        let key_der = Zeroizing::new(fs::read(&key_path)?);
        let id = peer_id(sign.public_key())?;
        return Ok(Identity {
            sign,
            cert_der,
            key_der,
            id,
        });
    }
    let sign = MlDsaKey::generate().map_err(|err| NetError::Crypto(err.to_string()))?;
    let key = KeyPair::generate_for(&PKCS_ML_DSA_65)
        .map_err(|err| NetError::Tls(format!("peer certificate key: {err}")))?;
    let mut params = CertificateParams::new(vec!["aegis-devnet-peer".to_string()])
        .map_err(|err| NetError::Tls(format!("peer certificate: {err}")))?;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    let cert = params
        .self_signed(&key)
        .map_err(|err| NetError::Tls(format!("peer certificate: {err}")))?;
    let cert_der = cert.der().to_vec();
    let key_der = Zeroizing::new(key.serialize_der());
    fs::write(&seed_path, sign.seed())?;
    restrict_private(&seed_path)?;
    fs::write(&cert_path, &cert_der)?;
    fs::write(&key_path, key_der.as_slice())?;
    restrict_private(&key_path)?;
    let id = peer_id(sign.public_key())?;
    Ok(Identity {
        sign,
        cert_der,
        key_der,
        id,
    })
}

pub fn cert_path(home: &Path) -> PathBuf {
    home.join("peer.cert.der")
}

pub fn peer_id(public_key: &[u8]) -> Result<HashPair, NetError> {
    if public_key.len() != ML_DSA_PK_LEN {
        return Err(NetError::Msg("transport public key length"));
    }
    commit(domain::PEER, public_key).map_err(|err| NetError::Crypto(err.to_string()))
}

pub fn verify_binding(
    public_key: &[u8],
    exporter: &[u8],
    cert: &[u8],
    signature: &[u8],
) -> Result<HashPair, NetError> {
    if exporter.len() != EXPORTER_LEN || signature.len() != ML_DSA_SIG_LEN {
        return Err(NetError::Msg("peer binding length"));
    }
    verify(
        AlgorithmId::ML_DSA_65,
        public_key,
        &binding_message(exporter, cert),
        signature,
    )
    .map_err(|_| NetError::Msg("peer binding signature"))?;
    peer_id(public_key)
}

fn binding_message(exporter: &[u8], cert: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(exporter.len() + cert.len());
    message.extend_from_slice(exporter);
    message.extend_from_slice(cert);
    message
}

fn read_seed(path: &Path) -> Result<[u8; 32], NetError> {
    let bytes = fs::read(path)?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| NetError::Msg("peer seed length"))?;
    Ok(seed)
}

pub fn restrict_private(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        // The file must exist. This crate does not rewrite the Windows DACL.
        fs::metadata(path)?;
    }
    Ok(())
}

pub fn load_token(home: &Path) -> Result<String, NetError> {
    let path = home.join("rpc.token");
    if path.exists() {
        let text = fs::read_to_string(&path)?;
        return Ok(text.trim().to_string());
    }
    let bytes =
        aegis_crypto::random_bytes::<32>().map_err(|err| NetError::Crypto(err.to_string()))?;
    let text = aegis_primitives::hex_encode(&bytes);
    fs::write(&path, &text)?;
    restrict_private(&path)?;
    Ok(text)
}
