use super::{Hex, InvalidDigestFields, word};
use crate::crypto::{ALGORITHM, Digest, keccak256};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Context {
    chain_id: Hex<32>,
    account: Hex<20>,
    entry_point: Hex<20>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Request {
    version: u8,
    mode: u8,
    active_key_id: Hex<32>,
    policy_epoch: Hex<8>,
    guardian_set_version: Hex<8>,
    recovery_nonce: Hex<8>,
    target_slot: u8,
    current_key_hash: Hex<32>,
    #[serde(rename = "expectedPQKeyVersion")]
    expected_pq_key_version: Hex<8>,
    new_algorithm: u16,
    new_key_hash: Hex<32>,
    valid_after: u64,
    valid_until: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CancelRequest {
    version: u8,
    mode: u8,
    active_key_id: Hex<32>,
    policy_epoch: Hex<8>,
    guardian_set_version: Hex<8>,
    recovery_nonce: Hex<8>,
    queued_recovery_digest: Hex<32>,
    valid_after: u64,
    valid_until: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Approval {
    key_handle: String,
    context: Context,
    request: Request,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Cancellation {
    key_handle: String,
    context: Context,
    cancel_request: CancelRequest,
    queued_request: Request,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub(crate) enum RecoverySign {
    GuardianApprove(Approval),
    ReplacementPop(Approval),
    GuardianCancel(Cancellation),
}

pub(crate) struct Prepared {
    pub key_handle: String,
    pub digest: Digest,
    current: Hex<32>,
    replacement: Hex<32>,
    pop: bool,
    pub confirmation: Value,
}

impl Prepared {
    pub fn allows(&self, pk_hash: &str) -> bool {
        if self.pop {
            pk_hash == self.replacement.to_string()
        } else {
            pk_hash != self.current.to_string() && pk_hash != self.replacement.to_string()
        }
    }
}

impl Context {
    fn prefix(&self, domain: &[u8]) -> Result<Vec<Digest>, InvalidDigestFields> {
        if self.account.0 == [0; 20] || self.entry_point.0 == [0; 20] {
            return Err(InvalidDigestFields);
        }
        Ok(vec![
            keccak256(domain),
            self.chain_id.0,
            word(self.account.0),
            word(self.entry_point.0),
        ])
    }

    fn confirmation(
        &self,
        nonce: Hex<8>,
        start: u64,
        end: u64,
    ) -> Result<Value, InvalidDigestFields> {
        if end == 0 || end >= 1 << 48 || start > end || end - start > 30 * 86400 {
            return Err(InvalidDigestFields);
        }
        Ok(json!({
            "chainId": self.chain_id, "account": self.account, "entryPoint": self.entry_point,
            "recoveryNonce": nonce, "validAfter": start, "validUntil": end
        }))
    }
}

fn valid_snapshot(version: u8, mode: u8, id: Hex<32>, set: Hex<8>) -> bool {
    version == 1 && (1..=3).contains(&mode) && (mode == 1) == (id.0 == [0; 32]) && set.0 != [0; 8]
}

impl RecoverySign {
    pub fn prepare(self) -> Result<Prepared, InvalidDigestFields> {
        // This daemon only owns ML-DSA handles. Do not widen its structured signing policy.
        let mode = match &self {
            Self::GuardianApprove(a) | Self::ReplacementPop(a) => a.request.mode,
            Self::GuardianCancel(c) => c.cancel_request.mode,
        };
        if mode != 3 {
            return Err(InvalidDigestFields);
        }
        self.encode_fields()
    }

    fn encode_fields(self) -> Result<Prepared, InvalidDigestFields> {
        let pop = matches!(self, Self::ReplacementPop(_));
        match self {
            Self::GuardianApprove(a) | Self::ReplacementPop(a) => {
                let r = a.request;
                if !valid_snapshot(r.version, r.mode, r.active_key_id, r.guardian_set_version)
                    || !matches!(
                        (r.mode, r.target_slot, r.new_algorithm),
                        (1 | 2, 1, 1) | (2 | 3, 2, ALGORITHM)
                    )
                    || r.current_key_hash.0 == [0; 32]
                    || (r.mode != 1 && r.expected_pq_key_version.0 == [0; 8])
                    || (r.target_slot == 1
                        && (r.new_key_hash.0 == keccak256(&[0; 20])
                            || r.current_key_hash.0 == keccak256(&[0; 20])))
                    || r.new_key_hash.0 == [0; 32]
                    || r.new_key_hash == r.current_key_hash
                {
                    return Err(InvalidDigestFields);
                }
                let mut confirmation =
                    a.context
                        .confirmation(r.recovery_nonce, r.valid_after, r.valid_until)?;
                confirmation["kind"] = json!(if pop {
                    "replacement-pop"
                } else {
                    "guardian-approve"
                });
                confirmation["newKeyHash"] = json!(r.new_key_hash);
                let mut words = a.context.prefix(b"QuantumSafe.Recover.v1")?;
                words.extend([
                    word([r.version]),
                    word([r.mode]),
                    r.active_key_id.0,
                    word(r.policy_epoch.0),
                    word(r.guardian_set_version.0),
                    word(r.recovery_nonce.0),
                    word([r.target_slot]),
                    r.current_key_hash.0,
                    word(r.expected_pq_key_version.0),
                    word(r.new_algorithm.to_be_bytes()),
                    r.new_key_hash.0,
                    word(r.valid_after.to_be_bytes()),
                    word(r.valid_until.to_be_bytes()),
                ]);
                Ok(Prepared {
                    key_handle: a.key_handle,
                    digest: keccak256(words.as_flattened()),
                    current: r.current_key_hash,
                    replacement: r.new_key_hash,
                    pop,
                    confirmation,
                })
            }
            Self::GuardianCancel(c) => {
                let r = c.cancel_request;
                if !valid_snapshot(r.version, r.mode, r.active_key_id, r.guardian_set_version)
                    || r.queued_recovery_digest.0 == [0; 32]
                    || c.queued_request.mode != r.mode
                    || c.queued_request.recovery_nonce != r.recovery_nonce
                {
                    return Err(InvalidDigestFields);
                }
                // RecoverCancel binds only the digest. Authenticate the two excluded
                // identities from its Recover preimage, even after guardian changes.
                let queued = Self::GuardianApprove(Approval {
                    key_handle: c.key_handle,
                    context: c.context,
                    request: c.queued_request,
                })
                .encode_fields()?;
                if queued.digest != r.queued_recovery_digest.0 {
                    return Err(InvalidDigestFields);
                }
                let mut confirmation =
                    c.context
                        .confirmation(r.recovery_nonce, r.valid_after, r.valid_until)?;
                confirmation["kind"] = json!("guardian-cancel");
                confirmation["queuedDigest"] = json!(r.queued_recovery_digest);
                let mut words = c.context.prefix(b"QuantumSafe.RecoverCancel.v1")?;
                words.extend([
                    word([r.version]),
                    word([r.mode]),
                    r.active_key_id.0,
                    word(r.policy_epoch.0),
                    word(r.guardian_set_version.0),
                    word(r.recovery_nonce.0),
                    r.queued_recovery_digest.0,
                    word(r.valid_after.to_be_bytes()),
                    word(r.valid_until.to_be_bytes()),
                ]);
                Ok(Prepared {
                    digest: keccak256(words.as_flattened()),
                    confirmation,
                    ..queued
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{PrivateKey, verify};

    fn vectors() -> Vec<Value> {
        serde_json::from_str(include_str!(
            "../../../../contracts/test/fixtures/phase9-recovery-digests.json"
        ))
        .unwrap()
    }

    fn body(mut v: Value) -> Value {
        v.as_object_mut().unwrap().remove("digest");
        v["keyHandle"] = json!("00".repeat(16));
        v["kind"] = json!(if v.get("request").is_some() {
            "guardian-approve"
        } else {
            "guardian-cancel"
        });
        v
    }

    #[test]
    fn production_vectors_and_signatures() {
        let (pk, sk) = PrivateKey::generate().unwrap();
        let vectors = vectors();
        assert_eq!(vectors.len(), 12);
        for (i, mut v) in vectors.iter().cloned().enumerate() {
            if v.get("cancelRequest").is_some() {
                v["queuedRequest"] = vectors[i - 1]["request"].clone();
            }
            let expected = v["digest"].clone();
            let value = body(v);
            let input: RecoverySign = serde_json::from_value(value.clone()).unwrap();
            let prepared = input.encode_fields().unwrap();
            let signer: RecoverySign = serde_json::from_value(value.clone()).unwrap();
            let request = value.get("request").unwrap_or(&value["cancelRequest"]);
            if request["mode"] == 3 {
                assert_eq!(signer.prepare().unwrap().digest, prepared.digest);
            } else {
                assert!(signer.prepare().is_err());
                if value.get("request").is_some() {
                    let mut pop = value;
                    pop["kind"] = json!("replacement-pop");
                    assert!(
                        serde_json::from_value::<RecoverySign>(pop)
                            .unwrap()
                            .prepare()
                            .is_err()
                    );
                }
            }
            assert_eq!(hex::encode(prepared.digest), expected);
            let signature = sk.sign(&prepared.digest).unwrap();
            assert!(verify(&pk, &prepared.digest, &signature));
        }
    }

    #[test]
    fn guardian_roles_are_bound_to_the_queued_preimage() {
        let vectors = vectors();
        let approval = body(vectors[0].clone());
        let mut cancel = body(vectors[1].clone());
        cancel["queuedRequest"] = approval["request"].clone();
        for value in [approval, cancel.clone()] {
            let prepared = serde_json::from_value::<RecoverySign>(value)
                .unwrap()
                .prepare()
                .unwrap();
            assert!(!prepared.allows(&"ab".repeat(32)));
            assert!(!prepared.allows(&"cd".repeat(32)));
            assert!(prepared.allows(&"ef".repeat(32)));
        }
        cancel["queuedRequest"]["currentKeyHash"] = json!("ef".repeat(32));
        assert!(
            serde_json::from_value::<RecoverySign>(cancel)
                .unwrap()
                .prepare()
                .is_err()
        );
    }

    #[test]
    fn rejects_invalid_mode_slot_and_snapshot_combinations() {
        for (index, field, value) in [
            (6, "activeKeyId", json!("01".repeat(32))),
            (6, "currentKeyHash", json!("00".repeat(32))),
            (6, "newKeyHash", json!(hex::encode(keccak256(&[0; 20])))),
            (6, "targetSlot", json!(2)),
            (8, "newAlgorithm", json!(ALGORITHM)),
            (8, "expectedPQKeyVersion", json!("00".repeat(8))),
            (10, "activeKeyId", json!("00".repeat(32))),
            (10, "mode", json!(1)),
            (10, "targetSlot", json!(1)),
            (10, "mode", json!(4)),
        ] {
            let mut input = body(vectors().remove(index));
            input["request"][field] = value;
            assert!(
                serde_json::from_value::<RecoverySign>(input)
                    .unwrap()
                    .encode_fields()
                    .is_err()
            );
        }
    }

    #[test]
    fn rejects_extra_fields_wrong_kind_and_invalid_windows() {
        let v = body(vectors().remove(0));
        for (field, value) in [
            ("message", json!("00")),
            ("digest", json!("00")),
            ("kind", json!("guardian-cancel")),
            ("cancelRequest", Value::Null),
        ] {
            let mut input = v.clone();
            input[field] = value;
            assert!(serde_json::from_value::<RecoverySign>(input).is_err());
        }
        for (field, value) in [
            ("version", json!(2)),
            ("validAfter", json!(1)),
            ("validUntil", json!(1u64 << 48)),
            ("newAlgorithm", json!(1)),
            ("newKeyHash", json!("00".repeat(32))),
            ("targetSlot", json!(1)),
            ("mode", json!(2)),
            ("recoveryNonce", json!("00")),
            ("message", json!("x")),
        ] {
            let mut input = v.clone();
            input["request"][field] = value;
            assert!(
                serde_json::from_value::<RecoverySign>(input)
                    .ok()
                    .and_then(|v| v.prepare().ok())
                    .is_none()
            );
        }
    }
}
