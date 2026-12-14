//! Local test-only export. Build against the locked workspace dependencies with rustc.
//! Use the test CREATE address of 0x123456 at nonce 0, salt 7, chain 31337.
//! Only public keys, digests and signatures leave this process.
use fips204::{
    ml_dsa_44,
    traits::{SerDes, Signer},
};
use quantumsafe_mldsa::crypto::keccak256 as hash;
use serde_json::json;

type Word = [u8; 32];

fn word(n: u64) -> Word {
    let mut w = [0; 32];
    w[24..].copy_from_slice(&n.to_be_bytes());
    w
}

fn digest(words: &[Word]) -> Word {
    hash(&words.concat())
}

fn hexword(value: impl AsRef<[u8]>) -> String {
    format!("0x{}", hex::encode(value))
}

fn main() {
    let mut account = [0; 32];
    account[12..]
        .copy_from_slice(&hex::decode("2413d83cd1bfb45eb033e656fb5c98b04838dd19").unwrap());
    let id = digest(&[account, word(7)]);
    let keys: Vec<_> = (0..5).map(|_| ml_dsa_44::try_keygen().unwrap()).collect();
    let public: Vec<_> = keys.iter().map(|(pk, _)| pk.clone().into_bytes()).collect();
    let main = hash(&public[0]);
    let new = hash(&public[4]);
    let sign = |i: usize, d: Word| hexword(keys[i].1.try_sign(&d, &[]).unwrap());
    let chain = word(31337);
    let ep = word(0x1007);
    let start = word(86400);
    let end = word(8 * 86400);
    let recovery = digest(&[
        hash(b"QuantumSafe.Recover.v1"),
        chain,
        account,
        ep,
        word(1),
        word(3),
        id,
        word(8),
        word(3),
        word(0),
        word(2),
        main,
        word(1),
        word(0x101),
        new,
        start,
        end,
    ]);
    let cancel = digest(&[
        hash(b"QuantumSafe.RecoverCancel.v1"),
        chain,
        account,
        ep,
        word(1),
        word(3),
        id,
        word(8),
        word(3),
        word(0),
        recovery,
        start,
        end,
    ]);
    let post = digest(&[
        hash(b"QuantumSafe.UserOp.v1"),
        chain,
        account,
        ep,
        hash(b"post-recovery op"),
        word(1),
        word(3),
        id,
        word(9),
        word(0),
        word(0),
    ]);
    let result = json!({
        "keys": public.iter().map(hexword).collect::<Vec<_>>(),
        "digest": hexword(recovery), "cancelDigest": hexword(cancel),
        "approve0": sign(1,recovery), "approve1": sign(2,recovery),
        "cancel0": sign(1,cancel), "cancel1": sign(2,cancel),
        "oldPop": sign(0,recovery), "pop": sign(4,recovery),
        "oldSignature": sign(0,post), "newSignature": sign(4,post)
    });
    println!("{}", serde_json::to_string_pretty(&result).unwrap());
}
