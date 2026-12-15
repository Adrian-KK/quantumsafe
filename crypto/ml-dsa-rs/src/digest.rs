use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};

use crate::crypto::{Digest, keccak256};

pub(crate) mod recovery;

pub const DOMAINS: [&str; 6] = [
    "QuantumSafe.UserOp.v1",
    "QuantumSafe.Register.v1",
    "QuantumSafe.Migrate.v1",
    "QuantumSafe.Rotate.v1",
    "QuantumSafe.GuardianConfig.v1",
    "QuantumSafe.RecoveryCancel.v1",
];
pub const POP_DOMAINS: [&str; 4] = [
    "QuantumSafe.Register.v1.PoP",
    "QuantumSafe.Migrate.v1.PoP",
    "QuantumSafe.Rotate.v1.PoP",
    "QuantumSafe.GuardianConfig.v1.PoP",
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Hex<const N: usize>(pub [u8; N]);

impl<const N: usize> Hex<N> {
    pub fn parse(value: &str) -> Option<Self> {
        let mut bytes = [0; N];
        if value.bytes().any(|byte| byte.is_ascii_uppercase()) {
            return None;
        }
        hex::decode_to_slice(value, &mut bytes).ok()?;
        Some(Self(bytes))
    }
}

impl<const N: usize> fmt::Display for Hex<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl<const N: usize> Serialize for Hex<N> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de, const N: usize> Deserialize<'de> for Hex<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).ok_or_else(|| D::Error::custom("invalid hex or byte length"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidDigestFields;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserOpRequest {
    pub operation: u8,
    pub chain_id: Hex<32>,
    pub account: Hex<20>,
    pub entry_point: Hex<20>,
    pub user_op_hash: Hex<32>,
    pub version: u8,
    pub mode: u8,
    pub key_id: Hex<32>,
    pub policy_epoch: Hex<8>,
    pub valid_after: u64,
    pub valid_until: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PopRequest {
    pub operation: u8,
    pub chain_id: Hex<32>,
    pub account: Hex<20>,
    pub pk_hash: Hex<32>,
    pub target_key_id: Hex<32>,
    pub target_key_version: Hex<8>,
    pub policy_epoch: Hex<8>,
}

pub fn domain(operation: u8) -> Result<Digest, InvalidDigestFields> {
    DOMAINS
        .get(usize::from(operation))
        .map(|label| keccak256(label.as_bytes()))
        .ok_or(InvalidDigestFields)
}

impl UserOpRequest {
    pub fn encoding(&self) -> Result<[u8; 352], InvalidDigestFields> {
        const MAX_U48: u64 = (1 << 48) - 1;
        if self.version != 1
            || !(1..=3).contains(&self.mode)
            || (self.mode == 1) != (self.key_id.0 == [0; 32])
            || self.valid_after > MAX_U48
            || self.valid_until > MAX_U48
            || (self.valid_until != 0 && self.valid_after > self.valid_until)
        {
            return Err(InvalidDigestFields);
        }
        let mut bytes = [0; 352];
        let words = [
            domain(self.operation)?,
            self.chain_id.0,
            word(self.account.0),
            word(self.entry_point.0),
            self.user_op_hash.0,
            word([self.version]),
            word([self.mode]),
            self.key_id.0,
            word(self.policy_epoch.0),
            word(self.valid_after.to_be_bytes()),
            word(self.valid_until.to_be_bytes()),
        ];
        encode_words(&mut bytes, &words);
        Ok(bytes)
    }

    pub fn digest(&self) -> Result<Digest, InvalidDigestFields> {
        Ok(keccak256(&self.encoding()?))
    }
}

impl PopRequest {
    pub fn encoding(&self) -> Result<[u8; 224], InvalidDigestFields> {
        let operation = self.operation.checked_sub(1).ok_or(InvalidDigestFields)?;
        let label = POP_DOMAINS
            .get(usize::from(operation))
            .ok_or(InvalidDigestFields)?;
        let words = [
            keccak256(label.as_bytes()),
            self.chain_id.0,
            word(self.account.0),
            self.pk_hash.0,
            self.target_key_id.0,
            word(self.target_key_version.0),
            word(self.policy_epoch.0),
        ];
        let mut bytes = [0; 224];
        encode_words(&mut bytes, &words);
        Ok(bytes)
    }

    pub fn digest(&self) -> Result<Digest, InvalidDigestFields> {
        Ok(keccak256(&self.encoding()?))
    }
}

fn word<const N: usize>(bytes: [u8; N]) -> [u8; 32] {
    let mut word = [0; 32];
    word[32 - N..].copy_from_slice(&bytes);
    word
}

fn encode_words<const N: usize>(output: &mut [u8], words: &[[u8; 32]; N]) {
    for (dest, word) in output.as_chunks_mut::<32>().0.iter_mut().zip(words) {
        dest.copy_from_slice(word);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn policy_cancel_matches_daemon_and_solidity() {
        let v: Value = serde_json::from_str(include_str!(
            "../../../contracts/test/fixtures/phase9s-userop.json"
        ))
        .unwrap();
        let mut op: UserOpRequest = serde_json::from_value(v["request"].clone()).unwrap();
        let digest = op.digest().unwrap();
        assert_eq!(format!("0x{}", hex::encode(digest)), v["digest"]);
        let raw = |key: &str| hex::decode(&v[key].as_str().unwrap()[2..]).unwrap();
        assert!(crate::crypto::verify(
            &raw("publicKey").try_into().unwrap(),
            &digest,
            &raw("signature").try_into().unwrap()
        ));
        op.operation = 6;
        assert!(op.digest().is_err());
        assert_eq!(POP_DOMAINS.len(), 4);
    }

    #[test]
    fn reconciles_phase2_codec_vectors() {
        let fixture: Value =
            serde_json::from_str(include_str!("../tests/fixtures/phase2-digests.json")).unwrap();
        assert_eq!(
            keccak256(b""),
            Hex::<32>::parse(fixture["keccakEmpty"].as_str().unwrap())
                .unwrap()
                .0
        );
        for item in fixture["domains"].as_array().unwrap() {
            let op = item["operation"].as_u64().unwrap() as u8;
            assert_eq!(
                hex::encode(domain(op).unwrap()),
                item["domain"].as_str().unwrap()
            );
        }
        for item in fixture["pkHashes"].as_array().unwrap() {
            let material = hex::decode(item["material"].as_str().unwrap()).unwrap();
            assert_eq!(
                hex::encode(keccak256(&material)),
                item["pkHash"].as_str().unwrap()
            );
        }
        let item = &fixture["userOp"];
        let user_op: UserOpRequest = serde_json::from_value(item["request"].clone()).unwrap();
        assert_eq!(
            hex::encode(user_op.encoding().unwrap()),
            item["encoding"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(user_op.digest().unwrap()),
            item["digest"].as_str().unwrap()
        );
        for item in fixture["pops"].as_array().unwrap() {
            let request: PopRequest = serde_json::from_value(item["request"].clone()).unwrap();
            assert_eq!(
                hex::encode(request.encoding().unwrap()),
                item["encoding"].as_str().unwrap()
            );
            assert_eq!(
                hex::encode(request.digest().unwrap()),
                item["digest"].as_str().unwrap()
            );
        }
        let mut request: PopRequest =
            serde_json::from_value(fixture["pops"][0]["request"].clone()).unwrap();
        for operation in [0, 5] {
            request.operation = operation;
            assert!(request.digest().is_err());
        }
    }
}
