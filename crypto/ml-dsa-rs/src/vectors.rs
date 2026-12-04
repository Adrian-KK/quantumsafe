//! Test-only NIST ACVP and cross-library helpers.

use std::{convert::Infallible, fs, io::Read, path::PathBuf};

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use fips204::{
    ml_dsa_44,
    traits::{KeyGen, SerDes, Signer, Verifier},
};
use flate2::read::GzDecoder;
use ml_dsa::{
    B32, EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, Keypair, MlDsa44, SigningKey,
    VerifyingKey,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::{
    crypto::{Digest, keccak256},
    secrets::Seed,
    store::random,
};

const ARCHIVE: &str = "tests/fixtures/acvp";
const GOLDEN: &str = "tests/fixtures/phase4-golden.json";
const ORACLE: [&str; 2] = ["fips204 0.5.0", "ml-dsa 0.1.2"];
const SEED_LABEL: &str = "QuantumSafe Phase 4 Golden Differential test-only key v1";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Source {
    name: String,
    sha256: String,
    archive_sha256: String,
}

fn hash(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn fixture_path(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(path)
}

fn load_acvp(suite: &str, kind: &str) -> Value {
    let name = format!("ML-DSA-{suite}-FIPS204-{kind}.json");
    let sources: Vec<Source> =
        serde_json::from_str(include_str!("../tests/fixtures/acvp/manifest.json")).unwrap();
    let source = sources.iter().find(|source| source.name == name).unwrap();
    let archive = fs::read(fixture_path(&format!("{ARCHIVE}/{name}.gz.aes"))).unwrap();
    assert_eq!(hash(&archive), source.archive_sha256);
    let (nonce, encrypted) = archive.split_at(12);
    let key = Sha256::digest(b"QuantumSafe public NIST ACVP archive v1");
    let compressed = Zeroizing::new(
        Aes256Gcm::new_from_slice(&key)
            .unwrap()
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: encrypted,
                    aad: name.as_bytes(),
                },
            )
            .unwrap(),
    );
    let mut original = Zeroizing::new(Vec::new());
    GzDecoder::new(compressed.as_slice())
        .read_to_end(&mut original)
        .unwrap();
    assert_eq!(hash(&original), source.sha256);
    serde_json::from_slice(&original).unwrap()
}

fn write_report(name: &str, value: &Value) {
    if let Some(directory) = std::env::var_os("QS_PHASE3_EVIDENCE") {
        let path = PathBuf::from(directory).join(name);
        fs::write(
            path,
            format!("{}\n", serde_json::to_string_pretty(value).unwrap()),
        )
        .unwrap();
    }
}

fn bytes(case: &Value, field: &str) -> Vec<u8> {
    hex::decode(case[field].as_str().unwrap()).unwrap()
}

fn fixed<const N: usize>(case: &Value, field: &str) -> [u8; N] {
    bytes(case, field)
        .try_into()
        .unwrap_or_else(|_| panic!("unexpected {field} size"))
}

fn secret_bytes<const N: usize>(case: &mut Value, field: &str) -> Zeroizing<[u8; N]> {
    let field_value = case.as_object_mut().unwrap().remove(field).unwrap();
    let Value::String(field_value) = field_value else {
        panic!("expected hex string")
    };
    let value = Zeroizing::new(field_value);
    let mut output = Zeroizing::new([0; N]);
    hex::decode_to_slice(value.as_bytes(), output.as_mut()).unwrap();
    output
}

// This adapter is scoped to known-answer tests and supplies exactly one
// prescribed 32-byte ACVP randomizer to either library.
struct VectorRng<'a>(&'a Seed);

impl fips204::RngCore for VectorRng<'_> {
    fn next_u32(&mut self) -> u32 {
        unreachable!()
    }
    fn next_u64(&mut self) -> u64 {
        unreachable!()
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        dest.copy_from_slice(&self.0.0);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), fips204::RngError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl fips204::CryptoRng for VectorRng<'_> {}

impl rand_core::TryRng for VectorRng<'_> {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!()
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!()
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        dest.copy_from_slice(&self.0.0);
        Ok(())
    }
}

impl rand_core::TryCryptoRng for VectorRng<'_> {}

fn fips_verify(pk: &[u8; 1312], message: &[u8], ctx: &[u8], signature: &[u8; 2420]) -> bool {
    ml_dsa_44::PublicKey::try_from_bytes(*pk).is_ok_and(|key| key.verify(message, signature, ctx))
}

fn rustcrypto_verify(pk: &[u8; 1312], message: &[u8], ctx: &[u8], signature: &[u8; 2420]) -> bool {
    let key = VerifyingKey::<MlDsa44>::decode(&EncodedVerifyingKey::<MlDsa44>::from(*pk));
    ml_dsa::Signature::<MlDsa44>::decode(&EncodedSignature::<MlDsa44>::from(*signature))
        .is_some_and(|signature| key.verify_with_context(message, ctx, &signature))
}

#[allow(
    deprecated,
    reason = "FIPS 204 expanded encoding is required for exact ACVP vectors"
)]
fn keygen(case: &mut Value, expected: &mut Value) -> [bool; 2] {
    let seed = Seed(*secret_bytes(case, "seed"));
    let pk_expected = fixed::<1312>(expected, "pk");
    let sk_expected = secret_bytes::<2560>(expected, "sk");
    let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&seed.0);
    let fips_secret = Zeroizing::new(sk.into_bytes());
    let rustcrypto = SigningKey::<MlDsa44>::from_seed(&B32::from(seed.0));
    let mut rustcrypto_secret = rustcrypto.expanded_key().to_expanded();
    let result = [
        pk.into_bytes() == pk_expected && *fips_secret == *sk_expected,
        rustcrypto.verifying_key().encode().as_slice() == pk_expected
            && rustcrypto_secret.as_slice() == sk_expected.as_slice(),
    ];
    use zeroize::Zeroize;
    rustcrypto_secret.as_mut_slice().zeroize();
    result
}

#[derive(Clone, Copy)]
enum Interface {
    Pure,
    Internal,
    ExternalMu,
}

#[allow(deprecated, reason = "NIST sigGen supplies the expanded FIPS 204 key")]
fn siggen(case: &mut Value, expected: &Value, interface: Interface, hedged: bool) -> [bool; 2] {
    let key = secret_bytes::<2560>(case, "sk");
    let mut expanded = ml_dsa::ExpandedSigningKeyBytes::<MlDsa44>::from(*key);
    let rc = ExpandedSigningKey::<MlDsa44>::from_expanded(&expanded);
    use zeroize::Zeroize;
    expanded.as_mut_slice().zeroize();
    let fips = ml_dsa_44::PrivateKey::try_from_bytes(*key).unwrap();
    let expected = fixed::<2420>(expected, "signature");
    let rnd = Seed(if hedged {
        *secret_bytes(case, "rnd")
    } else {
        [0; 32]
    });
    let mut rng = VectorRng(&rnd);
    let (fips_sig, rc_sig) = match interface {
        Interface::Pure => {
            let message = bytes(case, "message");
            let ctx = bytes(case, "context");
            let fips_sig = fips.try_sign_with_seed(&rnd.0, &message, &ctx).unwrap();
            let rc_sig = if hedged {
                rc.sign_randomized(&message, &ctx, &mut rng).unwrap()
            } else {
                rc.sign_deterministic(&message, &ctx).unwrap()
            };
            // NIST sigVer has no passing empty-context Pure case in this snapshot.
            // The upstream known-answer signature still provides that positive check.
            let pk: [u8; 1312] = rc.verifying_key().encode().into();
            assert!(fips_verify(&pk, &message, &ctx, &expected));
            assert!(rustcrypto_verify(&pk, &message, &ctx, &expected));
            (fips_sig, rc_sig)
        }
        Interface::Internal => {
            let message = bytes(case, "message");
            (
                fips.sign_internal(&mut rng, &message, hedged).unwrap(),
                rc.sign_internal(&[&message], &B32::from(rnd.0)),
            )
        }
        Interface::ExternalMu => {
            let mu = fixed::<64>(case, "mu");
            let fips_sig = fips.sign_mu(&mut rng, &mu, hedged).unwrap();
            let mu = mu.into();
            let rc_sig = if hedged {
                rc.sign_mu_randomized(&mu, &mut rng).unwrap()
            } else {
                rc.sign_mu_deterministic(&mu)
            };
            (fips_sig, rc_sig)
        }
    };
    [fips_sig == expected, rc_sig.encode().as_slice() == expected]
}

#[allow(deprecated, reason = "NIST internal verification hooks are test-only")]
fn sigver(case: &Value, expected: &Value, interface: Interface) -> [bool; 2] {
    let pk = fixed::<1312>(case, "pk");
    let sig = fixed::<2420>(case, "signature");
    let expected = expected["testPassed"].as_bool().unwrap();
    let fips = ml_dsa_44::PublicKey::try_from_bytes(pk).ok();
    let rc_pk = VerifyingKey::<MlDsa44>::decode(&EncodedVerifyingKey::<MlDsa44>::from(pk));
    let rc_sig = ml_dsa::Signature::<MlDsa44>::decode(&EncodedSignature::<MlDsa44>::from(sig));
    let (fips, rustcrypto) = match interface {
        Interface::Pure => {
            let message = bytes(case, "message");
            let ctx = bytes(case, "context");
            (
                fips_verify(&pk, &message, &ctx, &sig),
                rustcrypto_verify(&pk, &message, &ctx, &sig),
            )
        }
        Interface::Internal => {
            let message = bytes(case, "message");
            (
                fips.is_some_and(|key| key.verify_internal(&message, &sig)),
                rc_sig.is_some_and(|signature| rc_pk.verify_internal(&message, &signature)),
            )
        }
        Interface::ExternalMu => {
            let mu = fixed::<64>(case, "mu");
            (
                fips.is_some_and(|key| key.verify_mu(&mu, &sig)),
                rc_sig.is_some_and(|signature| rc_pk.verify_mu(&mu.into(), &signature)),
            )
        }
    };
    [fips == expected, rustcrypto == expected]
}

#[test]
fn nist_acvp_ml_dsa_44() {
    let mut report = Vec::new();
    let mut skipped = Vec::new();
    let mut passed = [0usize; 2];
    let mut failed = [0usize; 2];
    for suite in ["keyGen", "sigGen", "sigVer"] {
        let mut prompts = load_acvp(suite, "prompt");
        let mut outputs = load_acvp(suite, "expectedResults");
        let prompts = prompts["testGroups"].as_array_mut().unwrap();
        let outputs = outputs["testGroups"].as_array_mut().unwrap();
        assert_eq!(prompts.len(), outputs.len());
        for (group, expected_group) in prompts.iter_mut().zip(outputs) {
            let tg = group["tgId"].as_u64().unwrap();
            assert_eq!(group["tgId"], expected_group["tgId"]);
            let parameter_set = group["parameterSet"].as_str().unwrap().to_owned();
            let interface = group["signatureInterface"].as_str();
            let prehash = group["preHash"] == "preHash";
            let hedged = group["deterministic"] == false;
            let (interface, label) = match (interface, group["externalMu"].as_bool()) {
                (Some("external"), _) => (Interface::Pure, "external-pure"),
                (Some("internal"), Some(true)) => (Interface::ExternalMu, "internal-external-mu"),
                (Some("internal"), Some(false)) => (Interface::Internal, "internal-message"),
                (None, _) if suite == "keyGen" => (Interface::Internal, "key-generation"),
                _ => panic!("unrecognized NIST ACVP group"),
            };
            let cases = group["tests"].as_array_mut().unwrap();
            let expected_cases = expected_group["tests"].as_array_mut().unwrap();
            assert_eq!(cases.len(), expected_cases.len());
            if parameter_set != "ML-DSA-44" || prehash {
                let reason = if prehash && parameter_set == "ML-DSA-44" {
                    "HashML-DSA separate algorithm"
                } else {
                    "only ML-DSA-44 is in scope"
                };
                skipped.push(json!({"suite":suite,"group":tg,"count":cases.len(),"parameterSet":parameter_set,"reason":reason}));
                // Even skipped groups may contain upstream plaintext test keys.
                for item in cases.iter_mut().chain(expected_cases.iter_mut()) {
                    use zeroize::Zeroize;
                    for name in ["seed", "sk", "rnd"] {
                        if let Some(Value::String(mut value)) =
                            item.as_object_mut().unwrap().remove(name)
                        {
                            value.zeroize();
                        }
                    }
                }
                continue;
            }
            let mut outcomes = Vec::new();
            let mut empty_ctx = 0;
            let mut expected_valid = 0;
            let mut expected_invalid = 0;
            for (case, expected) in cases.iter_mut().zip(expected_cases) {
                let tc_id = case["tcId"].as_u64().unwrap();
                assert_eq!(case["tcId"], expected["tcId"]);
                empty_ctx += usize::from(case["context"] == "");
                expected_valid += usize::from(expected["testPassed"] == true);
                expected_invalid += usize::from(expected["testPassed"] == false);
                let result = match suite {
                    "keyGen" => keygen(case, expected),
                    "sigGen" => siggen(case, expected, interface, hedged),
                    _ => sigver(case, expected, interface),
                };
                for (i, success) in result.into_iter().enumerate() {
                    if success {
                        passed[i] += 1;
                    } else {
                        failed[i] += 1;
                    }
                }
                outcomes.push(json!({
                    "tcId": tc_id,
                    "context": case["context"].as_str().unwrap_or(""),
                    "expectedValid": expected["testPassed"].as_bool().unwrap_or(true),
                    "fips204": result[0],
                    "rustcrypto": result[1],
                }));
            }
            let fips_pass = outcomes
                .iter()
                .filter(|item| item["fips204"] == true)
                .count();
            let rc_pass = outcomes
                .iter()
                .filter(|item| item["rustcrypto"] == true)
                .count();
            report.push(json!({"suite":suite,"group":tg,"interface":label,"hedged":hedged,
                "count":outcomes.len(),"passByLibrary":[fips_pass,rc_pass],
                "emptyContext":empty_ctx,"expectedValid":expected_valid,"expectedInvalid":expected_invalid,
                "cases":outcomes}));
        }
    }
    write_report(
        "acvp-report.json",
        &json!({"libraries":ORACLE,"pass":passed,"fail":failed,
        "groups":report,"skippedGroups":skipped,"sourceManifest":"crypto/ml-dsa-rs/tests/fixtures/acvp/manifest.json",
        "additionalVerification":"The 30 external Pure sigGen known answers also verify in both libraries, including the two empty-context positives."}),
    );
    assert_eq!(passed, [160, 160]);
    assert_eq!(failed, [0, 0]);
}

fn fixture_digest() -> Digest {
    let fixture: Value =
        serde_json::from_str(include_str!("../tests/fixtures/phase2-digests.json")).unwrap();
    fixed(&fixture["userOp"], "digest")
}

fn checks(pk: [u8; 1312], digest: Digest, sig: [u8; 2420]) -> Value {
    let mut bad_pk = pk;
    bad_pk[0] ^= 1;
    let mut bad_digest = digest;
    bad_digest[0] ^= 1;
    let mut bad_signature = sig;
    bad_signature[0] ^= 1;
    let mut double_prefix = vec![0, 0];
    double_prefix.extend_from_slice(&digest);
    let hex_message = hex::encode(digest);
    type VerificationCase<'a> = (
        &'static str,
        &'a [u8; 1312],
        &'a [u8],
        &'a [u8],
        &'a [u8; 2420],
        bool,
    );
    let cases: [VerificationCase<'_>; 7] = [
        ("valid", &pk, &digest, &[], &sig, true),
        ("digestBit0", &pk, &bad_digest, &[], &sig, false),
        ("publicKeyBit0", &bad_pk, &digest, &[], &sig, false),
        ("signatureBit0", &pk, &digest, &[], &bad_signature, false),
        ("nonEmptyContext", &pk, &digest, &[1], &sig, false),
        ("doublePurePrefix", &pk, &double_prefix, &[], &sig, false),
        (
            "hexTextMessage",
            &pk,
            hex_message.as_bytes(),
            &[],
            &sig,
            false,
        ),
    ];
    let values: Vec<_> = cases
        .into_iter()
        .map(|(case, pk, msg, ctx, sig, expected)| {
            let fips = fips_verify(pk, msg, ctx, sig);
            let rc = rustcrypto_verify(pk, msg, ctx, sig);
            assert_eq!((fips, rc), (expected, expected), "{case}");
            json!({"case":case,"expected":expected,"verified":[fips,rc]})
        })
        .collect();
    json!(values)
}

#[test]
#[allow(
    deprecated,
    reason = "compare exact expanded secret encodings without printing them"
)]
fn dual_library_differential_and_phase4_golden() {
    let seed = Seed(Sha256::digest(SEED_LABEL.as_bytes()).into());
    let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&seed.0);
    let pk = pk.into_bytes();
    let rc = SigningKey::<MlDsa44>::from_seed(&B32::from(seed.0));
    let mut rc_secret = rc.expanded_key().to_expanded();
    let fips_secret = Zeroizing::new(sk.clone().into_bytes());
    assert!(rc.verifying_key().encode().as_slice() == pk);
    assert!(rc_secret.as_slice() == fips_secret.as_slice());
    use zeroize::Zeroize;
    rc_secret.as_mut_slice().zeroize();
    let digest = fixture_digest();
    let deterministic = sk.try_sign_with_seed(&[0; 32], &digest, &[]).unwrap();
    let second: [u8; 2420] = rc
        .expanded_key()
        .sign_deterministic(&digest, &[])
        .unwrap()
        .encode()
        .into();
    assert!(deterministic == second);
    let fips_hedged = sk.try_sign(&digest, &[]).unwrap();
    let rnd = Seed(random().unwrap());
    let rc_hedged: [u8; 2420] = rc
        .expanded_key()
        .sign_randomized(&digest, &[], &mut VectorRng(&rnd))
        .unwrap()
        .encode()
        .into();
    assert!(fips_hedged != deterministic && rc_hedged != deterministic);
    let runtime = [
        ("fips204", "deterministic", deterministic),
        ("RustCrypto", "deterministic", second),
        ("fips204", "hedged", fips_hedged),
        ("RustCrypto", "hedged", rc_hedged),
    ]
    .map(|(signer, mode, sig)| json!({"signer":signer,"mode":mode,"cases":checks(pk,digest,sig)}));
    write_report(
        "differential-report.json",
        &json!({"libraries":ORACLE,
        "sameSeedPublicKeyEqual":true,"sameSeedExpandedSecretKeyEqual":true,
        "deterministicSignatureEqual":true,"verificationAssertions":56,"failed":0,"runs":runtime}),
    );
    let path = fixture_path(GOLDEN);
    let hedged = if std::env::var_os("QS_PHASE3_WRITE_GOLDEN").is_some() {
        fips_hedged
    } else {
        let fixture: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        fixed(&fixture, "hedgedSignature")
    };
    let golden = json!({
        "testOnly":true,"algorithm":257,"interface":"Pure ML-DSA-44","context":"",
        "seedDerivation":{"algorithm":"SHA-256","utf8":SEED_LABEL,"seedSha256":hash(&seed.0)},
        "publicKey":hex::encode(pk),"pkHash":hex::encode(keccak256(&pk)),"digest":hex::encode(digest),
        "deterministicSignature":hex::encode(deterministic),"hedgedSignature":hex::encode(hedged),
        "verifiedBy":ORACLE,"mutationRule":"Flip bit 0 of the first byte of the named field. Non-empty context is 01.",
        "deterministicProof":checks(pk,digest,deterministic),"hedgedProof":checks(pk,digest,hedged),
    });
    if std::env::var_os("QS_PHASE3_WRITE_GOLDEN").is_some() {
        fs::write(
            path,
            format!("{}\n", serde_json::to_string_pretty(&golden).unwrap()),
        )
        .unwrap();
    } else {
        assert_eq!(
            serde_json::from_slice::<Value>(&fs::read(path).unwrap()).unwrap(),
            golden
        );
    }
}

fn phase4_public_case(pk: [u8; 1312], msg: &[u8], sig: [u8; 2420], expected: bool) -> Value {
    assert_eq!(fips_verify(&pk, msg, &[], &sig), expected);
    assert_eq!(rustcrypto_verify(&pk, msg, &[], &sig), expected);
    json!({"pk": hex::encode(pk), "msg": hex::encode(msg), "sig": hex::encode(sig), "expected": expected})
}

#[test]
#[ignore = "exports public test fixtures to QS_PHASE4_EXPORT_DIR"]
#[allow(deprecated, reason = "NIST sigGen supplies the expanded FIPS 204 key")]
fn phase4_export_public_vectors() {
    let directory = PathBuf::from(std::env::var_os("QS_PHASE4_EXPORT_DIR").unwrap());
    let mut acvp = serde_json::Map::new();
    for suite in ["sigGen", "sigVer"] {
        let mut prompts = load_acvp(suite, "prompt");
        let outputs = load_acvp(suite, "expectedResults");
        let groups = prompts["testGroups"].as_array_mut().unwrap();
        let answers = outputs["testGroups"].as_array().unwrap();
        assert_eq!(groups.len(), answers.len());
        let mut exported = 0;
        for (group, answer) in groups.iter_mut().zip(answers) {
            assert_eq!(group["tgId"], answer["tgId"]);
            if group["parameterSet"] != "ML-DSA-44"
                || group["signatureInterface"] != "external"
                || group["preHash"] == "preHash"
            {
                continue;
            }
            let cases = group["tests"].as_array_mut().unwrap();
            let expected_cases = answer["tests"].as_array().unwrap();
            assert_eq!(cases.len(), expected_cases.len());
            for (case, answer) in cases.iter_mut().zip(expected_cases) {
                assert_eq!(case["tcId"], answer["tcId"]);
                if case["context"] != "" {
                    continue;
                }
                let msg = bytes(case, "message");
                let (pk, sig, expected) = if suite == "sigGen" {
                    let key = secret_bytes::<2560>(case, "sk");
                    let mut expanded = ml_dsa::ExpandedSigningKeyBytes::<MlDsa44>::from(*key);
                    let rc = ExpandedSigningKey::<MlDsa44>::from_expanded(&expanded);
                    use zeroize::Zeroize;
                    expanded.as_mut_slice().zeroize();
                    (
                        rc.verifying_key().encode().into(),
                        fixed(answer, "signature"),
                        true,
                    )
                } else {
                    assert_eq!(answer["testPassed"], false);
                    (fixed(case, "pk"), fixed(case, "signature"), false)
                };
                let id = case["tcId"].as_u64().unwrap();
                assert!(
                    acvp.insert(
                        format!("{suite}_{id}"),
                        phase4_public_case(pk, &msg, sig, expected)
                    )
                    .is_none()
                );
                exported += 1;
            }
        }
        assert_eq!(exported, 2, "{suite}");
    }

    let seed = Seed(Sha256::digest(SEED_LABEL.as_bytes()).into());
    let rc = SigningKey::<MlDsa44>::from_seed(&B32::from(seed.0));
    let pk = rc.verifying_key().encode().into();
    let msg = fixture_digest();
    let rnd = Seed(random().unwrap());
    let hedged = rc
        .expanded_key()
        .sign_randomized(&msg, &[], &mut VectorRng(&rnd))
        .unwrap()
        .encode()
        .into();
    let with_context = rc
        .expanded_key()
        .sign_deterministic(&msg, &[1])
        .unwrap()
        .encode()
        .into();
    assert!(fips_verify(&pk, &msg, &[1], &with_context));
    assert!(rustcrypto_verify(&pk, &msg, &[1], &with_context));
    let cross = json!({
        "rustCryptoHedged": phase4_public_case(pk, &msg, hedged, true),
        "nonEmptyContext": phase4_public_case(pk, &msg, with_context, false),
    });
    for (name, contents) in [
        ("phase4-acvp.json", Value::Object(acvp)),
        ("phase4-cross.json", cross),
    ] {
        fs::write(
            directory.join(name),
            format!("{}\n", serde_json::to_string_pretty(&contents).unwrap()),
        )
        .unwrap();
    }
}
