use std::fmt;

use fips204::{
    ml_dsa_44,
    traits::{SerDes, Signer, Verifier},
};
use tiny_keccak::{Hasher, Keccak};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const PUBLIC_KEY_LEN: usize = 1312;
pub const EXPANDED_SECRET_KEY_LEN: usize = 2560;
pub const SIGNATURE_LEN: usize = 2420;
pub const ALGORITHM: u16 = 0x0101;
pub type Digest = [u8; 32];
pub type PublicKey = [u8; PUBLIC_KEY_LEN];
pub type Signature = [u8; SIGNATURE_LEN];

const _: () = {
    assert!(ml_dsa_44::PK_LEN == PUBLIC_KEY_LEN);
    assert!(ml_dsa_44::SK_LEN == EXPANDED_SECRET_KEY_LEN);
    assert!(ml_dsa_44::SIG_LEN == SIGNATURE_LEN);
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    KeyGeneration,
    Signing,
    InvalidKey,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct PrivateKey([u8; EXPANDED_SECRET_KEY_LEN]);

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl PrivateKey {
    pub(crate) fn generate() -> Result<(PublicKey, Self), CryptoError> {
        let (public, secret) = ml_dsa_44::try_keygen().map_err(|_| CryptoError::KeyGeneration)?;
        Ok((public.into_bytes(), Self(secret.into_bytes())))
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut key = Self([0; EXPANDED_SECRET_KEY_LEN]);
        if bytes.len() != key.0.len() {
            return Err(CryptoError::InvalidKey);
        }
        key.0.copy_from_slice(bytes);
        Ok(key)
    }

    pub(crate) fn bytes(&self) -> &[u8; EXPANDED_SECRET_KEY_LEN] {
        &self.0
    }

    pub(crate) fn sign(&self, digest: &Digest) -> Result<Signature, CryptoError> {
        let key =
            ml_dsa_44::PrivateKey::try_from_bytes(self.0).map_err(|_| CryptoError::InvalidKey)?;
        key.try_sign(digest, &[]).map_err(|_| CryptoError::Signing)
    }
}

pub fn verify(public_key: &PublicKey, digest: &Digest, signature: &Signature) -> bool {
    ml_dsa_44::PublicKey::try_from_bytes(*public_key)
        .is_ok_and(|key| key.verify(digest, signature, &[]))
}

pub fn keccak256(bytes: &[u8]) -> Digest {
    let mut state = Keccak::v256();
    state.update(bytes);
    let mut hash = [0; 32];
    state.finalize(&mut hash);
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_sizes_and_hedged_round_trip() {
        let (pk, sk) = PrivateKey::generate().unwrap();
        let digest = [42; 32];
        let signature = sk.sign(&digest).unwrap();
        let second = sk.sign(&digest).unwrap();
        assert_eq!(pk.len(), 1312);
        assert_eq!(sk.bytes().len(), 2560);
        assert_eq!(signature.len(), 2420);
        assert!(PrivateKey::from_bytes(&[0; 32]).is_err());
        assert!(verify(&pk, &digest, &signature));
        assert!(verify(&pk, &digest, &second));
        assert!(signature != second);
        assert!(!verify(&pk, &[43; 32], &signature));
        let mut modified = signature;
        modified[0] ^= 1;
        assert!(!verify(&pk, &digest, &modified));
    }

    #[test]
    fn private_key_is_redacted_and_zeroizes() {
        fn zeroizes_on_drop<T: ZeroizeOnDrop>() {}
        zeroizes_on_drop::<PrivateKey>();
        let (_, mut sk) = PrivateKey::generate().unwrap();
        assert_eq!(format!("{sk:?}"), "[REDACTED]");
        sk.zeroize();
        assert!(sk.bytes().iter().all(|byte| *byte == 0));
    }
}
