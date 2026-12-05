//! SLH-DSA-SHAKE-192s adapter.
//!
//! Hedged pure signatures (`hedged = true`) with context `AEGIS-V1`. The
//! 96-byte FIPS secret key is what the vault stores. SHA2-192s is registered
//! but disabled and is not implemented here.

use fips205::slh_dsa_shake_192s::{self, PK_LEN, SIG_LEN, SK_LEN};
use fips205::traits::{SerDes, Signer, Verifier};
use zeroize::{Zeroize, Zeroizing};

use aegis_primitives::SIGNING_CONTEXT;

use crate::CryptoError;

const _: () = assert!(PK_LEN == 48);
const _: () = assert!(SIG_LEN == 16224);
const _: () = assert!(SK_LEN == 96);

pub struct SlhKey {
    secret: Zeroizing<[u8; SK_LEN]>,
    public: [u8; PK_LEN],
}

impl core::fmt::Debug for SlhKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SlhKey")
            .field("public_len", &self.public.len())
            .finish()
    }
}

impl SlhKey {
    pub fn generate() -> Result<Self, CryptoError> {
        let (pk, sk) = slh_dsa_shake_192s::try_keygen().map_err(|_| CryptoError::Rng)?;
        let public = copy_exact(pk.into_bytes().as_ref())?;
        let secret_bytes = copy_exact(sk.into_bytes().as_ref())?;
        Ok(Self {
            secret: Zeroizing::new(secret_bytes),
            public,
        })
    }

    pub fn from_secret(secret: [u8; SK_LEN]) -> Result<Self, CryptoError> {
        // `[u8; N]` is Copy, so the library receives its own copy. The value
        // returned to the caller is wrapped and zeroized on drop.
        let sk = slh_dsa_shake_192s::PrivateKey::try_from_bytes(secret)
            .map_err(|_| CryptoError::Length)?;
        let public = copy_exact(sk.get_public_key().into_bytes().as_ref())?;
        Ok(Self {
            secret: Zeroizing::new(secret),
            public,
        })
    }

    pub fn public_key(&self) -> &[u8; PK_LEN] {
        &self.public
    }

    pub fn secret_bytes(&self) -> &[u8; SK_LEN] {
        &self.secret
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let sk = self.load()?;
        let sig = sk
            .try_sign(message, SIGNING_CONTEXT, true)
            .map_err(CryptoError::Sign)?;
        Ok(sig.to_vec())
    }

    /// Deterministic signature for differential vectors. The wallet uses [`Self::sign`].
    pub fn sign_deterministic(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let sk = self.load()?;
        let sig = sk
            .try_sign(message, SIGNING_CONTEXT, false)
            .map_err(CryptoError::Sign)?;
        Ok(sig.to_vec())
    }

    fn load(&self) -> Result<slh_dsa_shake_192s::PrivateKey, CryptoError> {
        let mut tmp = *self.secret;
        let sk =
            slh_dsa_shake_192s::PrivateKey::try_from_bytes(tmp).map_err(|_| CryptoError::Length)?;
        tmp.zeroize();
        Ok(sk)
    }
}

pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
    let pk_bytes: [u8; PK_LEN] = copy_exact(public_key)?;
    let sig_bytes: [u8; SIG_LEN] = copy_exact(signature)?;
    let pk =
        slh_dsa_shake_192s::PublicKey::try_from_bytes(pk_bytes).map_err(|_| CryptoError::Length)?;
    if pk.verify(message, &sig_bytes, SIGNING_CONTEXT) {
        Ok(())
    } else {
        Err(CryptoError::BadSignature)
    }
}

fn copy_exact<const N: usize>(bytes: &[u8]) -> Result<[u8; N], CryptoError> {
    let arr: &[u8; N] = bytes.try_into().map_err(|_| CryptoError::Length)?;
    Ok(*arr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hedged_slh_signature_verifies() {
        let key = SlhKey::generate().unwrap();
        let message = b"slh-intent";
        let sig = key.sign(message).unwrap();
        assert_eq!(sig.len(), SIG_LEN);
        verify(key.public_key(), message, &sig).unwrap();
        let mut bad = sig.clone();
        bad[10] ^= 0xff;
        assert_eq!(
            verify(key.public_key(), message, &bad).unwrap_err(),
            CryptoError::BadSignature
        );
        assert!(
            !format!("{key:?}").contains(&aegis_primitives::hex_encode(&key.secret_bytes()[..8]))
        );

        use slh_dsa::{Shake192s, SigningKey};
        let n = 24;
        let secret = key.secret_bytes();
        let theirs = SigningKey::<Shake192s>::slh_keygen_internal(
            &secret[..n],
            &secret[n..2 * n],
            &secret[2 * n..3 * n],
        );
        let their_pk = AsRef::<slh_dsa::VerifyingKey<Shake192s>>::as_ref(&theirs).to_bytes();
        assert_eq!(
            their_pk.as_slice(),
            key.public_key().as_slice(),
            "FIPS 205 KeyGen diverges between fips205 and RustCrypto"
        );
        let parsed = slh_dsa::Signature::<Shake192s>::try_from(sig.as_slice()).unwrap();
        theirs
            .as_ref()
            .try_verify_with_context(message, SIGNING_CONTEXT, &parsed)
            .expect("RustCrypto rejected a fips205 hedged signature");

        let deterministic = key.sign_deterministic(message).unwrap();
        let their_deterministic = theirs
            .try_sign_with_context(message, SIGNING_CONTEXT, None)
            .expect("rustcrypto deterministic sign");
        assert_eq!(
            deterministic.as_slice(),
            their_deterministic.to_bytes().as_slice(),
            "deterministic SLH-DSA signatures diverged"
        );
        verify(
            key.public_key(),
            message,
            their_deterministic.to_bytes().as_slice(),
        )
        .unwrap();
    }
}
