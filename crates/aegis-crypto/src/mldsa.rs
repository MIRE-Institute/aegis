//! ML-DSA-65 adapter.
//!
//! Signing uses the hedged FIPS 204 pure mode (`try_sign`) and context
//! `AEGIS-V1`. The vault stores the 32-byte seed, not the 4032-byte expanded
//! secret. `fips204` 0.5.0's deterministic `try_sign_with_seed` is available
//! for differential vectors; the wallet does not call it.
//!
//! Limitation: `fips204` does not document zeroing every internal copy of the
//! expanded secret. This adapter zeroizes the seed it owns.

use fips204::ml_dsa_65::{self, KG};
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use zeroize::Zeroizing;

use aegis_primitives::SIGNING_CONTEXT;

use crate::CryptoError;

pub const PK_LEN: usize = ml_dsa_65::PK_LEN;
pub const SIG_LEN: usize = ml_dsa_65::SIG_LEN;

const _: () = assert!(PK_LEN == 1952);
const _: () = assert!(SIG_LEN == 3309);

pub struct MlDsaKey {
    seed: Zeroizing<[u8; 32]>,
    public: [u8; PK_LEN],
}

impl core::fmt::Debug for MlDsaKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MlDsaKey")
            .field("public_len", &self.public.len())
            .finish()
    }
}

impl MlDsaKey {
    pub fn generate() -> Result<Self, CryptoError> {
        let seed = crate::random_bytes::<32>()?;
        Self::from_seed(seed)
    }

    pub fn from_seed(seed: [u8; 32]) -> Result<Self, CryptoError> {
        let (pk, _sk) = KG::keygen_from_seed(&seed);
        let public = copy_pk(pk.into_bytes())?;
        Ok(Self {
            seed: Zeroizing::new(seed),
            public,
        })
    }

    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    pub fn public_key(&self) -> &[u8; PK_LEN] {
        &self.public
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let (_pk, sk) = self.expand()?;
        let sig = sk
            .try_sign(message, SIGNING_CONTEXT)
            .map_err(CryptoError::Sign)?;
        Ok(sig.to_vec())
    }

    /// Deterministic signature (`rnd` supplied by the caller). Test vectors only.
    pub fn sign_deterministic(
        &self,
        message: &[u8],
        randomness: &[u8; 32],
    ) -> Result<Vec<u8>, CryptoError> {
        let (_pk, sk) = self.expand()?;
        let sig = sk
            .try_sign_with_seed(randomness, message, SIGNING_CONTEXT)
            .map_err(CryptoError::Sign)?;
        Ok(sig.to_vec())
    }

    fn expand(&self) -> Result<(ml_dsa_65::PublicKey, ml_dsa_65::PrivateKey), CryptoError> {
        let (pk, _sk) = KG::keygen_from_seed(&self.seed);
        let bytes = copy_pk(pk.into_bytes())?;
        if bytes != self.public {
            return Err(CryptoError::KeyMismatch);
        }
        let (pk, sk) = KG::keygen_from_seed(&self.seed);
        Ok((pk, sk))
    }
}

pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
    let pk_bytes: [u8; PK_LEN] = copy_exact(public_key)?;
    let sig_bytes: [u8; SIG_LEN] = copy_exact(signature)?;
    let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes).map_err(|_| CryptoError::Length)?;
    if pk.verify(message, &sig_bytes, SIGNING_CONTEXT) {
        Ok(())
    } else {
        Err(CryptoError::BadSignature)
    }
}

fn copy_pk(bytes: impl AsRef<[u8]>) -> Result<[u8; PK_LEN], CryptoError> {
    copy_exact(bytes.as_ref())
}

fn copy_exact<const N: usize>(bytes: &[u8]) -> Result<[u8; N], CryptoError> {
    let arr: &[u8; N] = bytes.try_into().map_err(|_| CryptoError::Length)?;
    Ok(*arr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hedged_signature_verifies_and_context_is_bound() {
        let key = MlDsaKey::generate().unwrap();
        let message = b"intent-bytes";
        let sig = key.sign(message).unwrap();
        verify(key.public_key(), message, &sig).unwrap();
        let mut bad = sig.clone();
        bad[0] ^= 0x01;
        assert_eq!(
            verify(key.public_key(), message, &bad).unwrap_err(),
            CryptoError::BadSignature
        );
        assert!(verify(key.public_key(), b"other", &sig).is_err());

        let (pk, sk) = KG::keygen_from_seed(key.seed());
        let foreign = sk.try_sign(message, b"other-context").unwrap();
        let pk_bytes = pk.into_bytes();
        assert!(
            !ml_dsa_65::PublicKey::try_from_bytes(pk_bytes)
                .unwrap()
                .verify(message, &foreign, SIGNING_CONTEXT),
            "a signature under a different context must not verify as AEGIS-V1"
        );
        assert!(!format!("{key:?}").contains(&aegis_primitives::hex_encode(key.seed())));
    }

    #[test]
    fn rustcrypto_ml_dsa_cross_verifies() {
        use ml_dsa::{Keypair, MlDsa65, SigningKey};

        let seed = [0x42u8; 32];
        let ours = MlDsaKey::from_seed(seed).unwrap();
        let theirs = SigningKey::<MlDsa65>::from_seed(&seed.into());
        let their_pk = theirs.verifying_key().encode();
        assert_eq!(
            their_pk.as_slice(),
            ours.public_key().as_slice(),
            "FIPS 204 KeyGen seed expansion diverges between fips204 and RustCrypto"
        );

        let message = b"cross-implementation";
        let rnd = [0u8; 32];
        let our_sig = ours.sign_deterministic(message, &rnd).unwrap();
        let their_sig = theirs
            .expanded_key()
            .sign_deterministic(message, SIGNING_CONTEXT)
            .expect("rustcrypto deterministic sign");
        assert_eq!(
            our_sig.as_slice(),
            their_sig.encode().as_slice(),
            "deterministic ML-DSA signatures diverged"
        );

        let hedged = ours.sign(message).unwrap();
        let parsed = ml_dsa::Signature::<MlDsa65>::try_from(hedged.as_slice()).unwrap();
        assert!(
            theirs
                .verifying_key()
                .verify_with_context(message, SIGNING_CONTEXT, &parsed),
            "RustCrypto rejected a fips204 hedged signature"
        );
        verify(ours.public_key(), message, their_sig.encode().as_slice()).unwrap();
    }
}
