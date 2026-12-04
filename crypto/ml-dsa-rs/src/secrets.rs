use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::store::{StoreError, random};

#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct BearerToken([u8; 64]);

impl BearerToken {
    pub(crate) fn generate() -> Result<Self, StoreError> {
        let entropy = Zeroizing::new(random::<32>()?);
        let mut token = Self([0; 64]);
        hex::encode_to_slice(entropy.as_ref(), &mut token.0).map_err(|_| StoreError::Randomness)?;
        Ok(token)
    }

    pub(crate) fn bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

impl fmt::Debug for BearerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[cfg(test)]
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct Seed(pub(crate) [u8; 32]);

#[cfg(test)]
impl fmt::Debug for Seed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_are_redacted_and_zeroize() {
        fn zeroizes_on_drop<T: ZeroizeOnDrop>() {}
        zeroizes_on_drop::<BearerToken>();
        zeroizes_on_drop::<Seed>();
        let mut token = BearerToken::generate().unwrap();
        let mut seed = Seed([1; 32]);
        assert_eq!(format!("{token:?}"), "[REDACTED]");
        assert_eq!(format!("{seed:?}"), "[REDACTED]");
        assert!(token.bytes().iter().all(u8::is_ascii_hexdigit));
        token.zeroize();
        seed.zeroize();
        assert!(token.bytes().iter().all(|byte| *byte == 0));
        assert!(seed.0.iter().all(|byte| *byte == 0));
    }
}
