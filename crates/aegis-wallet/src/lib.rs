//! Local vaults.
//!
//! Each file holds one family key. Secrets are not derived from a shared
//! mnemonic. The KDF is Argon2id and the payload is XChaCha20-Poly1305.
//! Devnet parameters are an explicit floor (`m=8192 KiB`, `t=2`, `p=1`), not
//! a production claim. Headers below that floor are rejected. Mainnet KDF
//! cost is a release blocker until it is benchmarked on the target hardware.
//!
//! `fips204` / `fips205` do not document wiping every internal secret copy.
//! This crate zeroizes the passphrase, KDF output, and the seed it stores.

#![forbid(unsafe_code)]

use std::fs::File;
use std::io::Write;
use std::path::Path;

use aegis_codec::{Decoder, Encoder};
use aegis_crypto::{key_id, MlDsaKey, SlhKey};
use aegis_primitives::{AlgorithmId, HashPair};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

const MAGIC: &[u8] = b"AEGISVAULT01";
const FILE_VERSION: u16 = 1;
const KDF_ARGON2ID: u16 = 1;
pub const DEVNET_MEM_KIB: u32 = 8192;
pub const DEVNET_TIME: u32 = 2;
pub const DEVNET_PARALLELISM: u32 = 1;
const MIN_MEM_KIB: u32 = 8192;
const MAX_MEM_KIB: u32 = 65_536;
const MIN_TIME: u32 = 2;
const MAX_TIME: u32 = 8;

#[derive(Debug, thiserror::Error)]
pub enum WalletError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("crypto: {0}")]
    Crypto(#[from] aegis_crypto::CryptoError),
    #[error("codec: {0}")]
    Codec(#[from] aegis_codec::CodecError),
    #[error("vault is corrupt or the passphrase is wrong")]
    Vault,
    #[error("vault KDF parameters are outside the allowed range")]
    Kdf,
    #[error("unsupported vault version")]
    Version,
    #[error("algorithm is not active")]
    Algorithm,
}

enum Secret {
    Ml(Box<MlDsaKey>),
    Sl(Box<SlhKey>),
}

pub struct OpenedVault {
    algorithm: AlgorithmId,
    public_key: Vec<u8>,
    secret: Secret,
}

impl OpenedVault {
    pub fn algorithm(&self) -> AlgorithmId {
        self.algorithm
    }

    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    pub fn key_id(&self) -> Result<HashPair, WalletError> {
        Ok(key_id(self.algorithm, &self.public_key)?)
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, WalletError> {
        match &self.secret {
            Secret::Ml(key) => Ok(key.sign(message)?),
            Secret::Sl(key) => Ok(key.sign(message)?),
        }
    }
}

pub fn generate_and_write(
    path: &Path,
    algorithm: AlgorithmId,
    passphrase: &[u8],
) -> Result<Vec<u8>, WalletError> {
    let (public_key, plaintext) = match algorithm.get() {
        0x0001 => {
            let key = MlDsaKey::generate()?;
            let public_key = key.public_key().to_vec();
            let plain = plaintext(algorithm, &public_key, key.seed())?;
            (public_key, plain)
        }
        0x0002 => {
            let key = SlhKey::generate()?;
            let public_key = key.public_key().to_vec();
            let plain = plaintext(algorithm, &public_key, key.secret_bytes())?;
            (public_key, plain)
        }
        _ => return Err(WalletError::Algorithm),
    };
    write_vault(path, &plaintext, passphrase)?;
    Ok(public_key)
}

pub fn open_vault(path: &Path, passphrase: &[u8]) -> Result<OpenedVault, WalletError> {
    let bytes = std::fs::read(path)?;
    let plain = decrypt_vault(&bytes, passphrase)?;
    let mut dec = Decoder::new(&plain);
    let algorithm = AlgorithmId::new(dec.u16()?);
    let public_key = dec.bytes(aegis_primitives::MAX_PK_LEN)?.to_vec();
    let secret = dec.bytes(4096)?.to_vec();
    dec.finish()?;
    let opened = match algorithm.get() {
        0x0001 => {
            let mut seed = [0u8; 32];
            if secret.len() != 32 {
                return Err(WalletError::Vault);
            }
            seed.copy_from_slice(&secret);
            let key = MlDsaKey::from_seed(seed)?;
            seed.zeroize();
            if key.public_key().as_slice() != public_key.as_slice() {
                return Err(WalletError::Vault);
            }
            OpenedVault {
                algorithm,
                public_key,
                secret: Secret::Ml(Box::new(key)),
            }
        }
        0x0002 => {
            let mut raw = [0u8; 96];
            if secret.len() != 96 {
                return Err(WalletError::Vault);
            }
            raw.copy_from_slice(&secret);
            let key = SlhKey::from_secret(raw)?;
            raw.zeroize();
            if key.public_key().as_slice() != public_key.as_slice() {
                return Err(WalletError::Vault);
            }
            OpenedVault {
                algorithm,
                public_key,
                secret: Secret::Sl(Box::new(key)),
            }
        }
        _ => return Err(WalletError::Algorithm),
    };
    Ok(opened)
}

fn plaintext(
    algorithm: AlgorithmId,
    public_key: &[u8],
    secret: &[u8],
) -> Result<Zeroizing<Vec<u8>>, WalletError> {
    let mut enc = Encoder::new();
    enc.u16(algorithm.get());
    enc.bytes(public_key)?;
    enc.bytes(secret)?;
    Ok(Zeroizing::new(enc.finish()))
}

fn write_vault(path: &Path, plaintext: &[u8], passphrase: &[u8]) -> Result<(), WalletError> {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    aegis_crypto::fill_random(&mut salt)?;
    aegis_crypto::fill_random(&mut nonce)?;
    let key = derive_key(
        passphrase,
        &salt,
        DEVNET_MEM_KIB,
        DEVNET_TIME,
        DEVNET_PARALLELISM,
    )?;
    let cipher =
        XChaCha20Poly1305::new_from_slice(key.as_slice()).map_err(|_| WalletError::Vault)?;
    let ciphertext = cipher
        .encrypt(XNonce::from_slice(&nonce), plaintext)
        .map_err(|_| WalletError::Vault)?;
    let mut enc = Encoder::new();
    enc.fixed(MAGIC);
    enc.u16(FILE_VERSION);
    enc.u16(KDF_ARGON2ID);
    enc.u32(DEVNET_MEM_KIB);
    enc.u32(DEVNET_TIME);
    enc.u32(DEVNET_PARALLELISM);
    enc.fixed(&salt);
    enc.fixed(&nonce);
    enc.bytes(&ciphertext)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut file = File::create(path)?;
    file.write_all(&enc.finish())?;
    file.sync_all()?;
    Ok(())
}

fn decrypt_vault(bytes: &[u8], passphrase: &[u8]) -> Result<Zeroizing<Vec<u8>>, WalletError> {
    let mut dec = Decoder::new(bytes);
    let magic: [u8; 12] = dec.fixed()?;
    if magic.as_slice() != MAGIC {
        return Err(WalletError::Vault);
    }
    if dec.u16()? != FILE_VERSION {
        return Err(WalletError::Version);
    }
    if dec.u16()? != KDF_ARGON2ID {
        return Err(WalletError::Kdf);
    }
    let mem = dec.u32()?;
    let time = dec.u32()?;
    let parallel = dec.u32()?;
    if !(MIN_MEM_KIB..=MAX_MEM_KIB).contains(&mem)
        || !(MIN_TIME..=MAX_TIME).contains(&time)
        || parallel != 1
    {
        return Err(WalletError::Kdf);
    }
    let salt: [u8; 16] = dec.fixed()?;
    let nonce: [u8; 24] = dec.fixed()?;
    let ciphertext = dec.bytes(1024 * 1024)?.to_vec();
    dec.finish()?;
    let key = derive_key(passphrase, &salt, mem, time, parallel)?;
    let cipher =
        XChaCha20Poly1305::new_from_slice(key.as_slice()).map_err(|_| WalletError::Vault)?;
    let plain = cipher
        .decrypt(XNonce::from_slice(&nonce), ciphertext.as_slice())
        .map_err(|_| WalletError::Vault)?;
    Ok(Zeroizing::new(plain))
}

fn derive_key(
    passphrase: &[u8],
    salt: &[u8],
    mem_kib: u32,
    time: u32,
    parallel: u32,
) -> Result<Zeroizing<[u8; 32]>, WalletError> {
    let params = Params::new(mem_kib, time, parallel, Some(32)).map_err(|_| WalletError::Kdf)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(passphrase, salt, key.as_mut())
        .map_err(|_| WalletError::Kdf)?;
    Ok(key)
}

trait ZeroizeInPlace {
    fn zeroize(&mut self);
}

impl ZeroizeInPlace for [u8; 32] {
    fn zeroize(&mut self) {
        zeroize::Zeroize::zeroize(self);
    }
}

impl ZeroizeInPlace for [u8; 96] {
    fn zeroize(&mut self) {
        zeroize::Zeroize::zeroize(self);
    }
}
