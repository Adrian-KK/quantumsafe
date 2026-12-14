# QuantumSafe Guardian recovery design

**Spec §7.1 security assumption.** Migration relies on the ECDSA private key still being uncompromised at migration time. PoP demonstrates possession of the new key. A party who already controls Legacy ECDSA can authorize an attacker-chosen key. The design makes no safe migration or recovery guarantee after such compromise, including harvest-now-decrypt-later scenarios. [Threat model §10.4](threat-model.md#104-威胁方与残余影响)

## Phase 9R scope

[ADR-014](adr/ADR-014.md) specifies the PQ-only relay in `IRecoveryManager` ABI v2.
Legacy and Hybrid recovery remain gated on M5. The account rejects non-PQ requests.
The interface version changed because finalization now takes both public material
and a PoP. The signed request and cancellation formats remain at version 1.

Three account-local records live at `G + 1 + 4*i` for `i = 0, 1, 2`, under `G = keccak256(abi.encode(account, keccak256("QuantumSafe.GuardianRegistry.v1")))`. Each contains a public-key hash, packed algorithm and ECDSA address metadata, and ML-DSA A/T code hashes. The version lives at `G + 0`. Every successful configuration verifies new Guardian PoP, preserves distinct identities and increments both the Guardian set version and policy epoch. The PQ migration gate requires all three to be configured, distinct, separate from the active key, and ML-DSA-44. PQ configuration continues to enforce the algorithm requirement. Account validation reads only the active policy and key slots under `S`.

The account intentionally allows reconfiguring the same `guardianIndex` with the same `pkHash` given valid current-policy authorization and a valid fresh Guardian PoP. This increments both `guardianSetVersion` and `policyEpoch`, invalidating old recovery snapshots even when the Guardian identity is unchanged. `ROTATE` rejects a same-key no-op rotation.

## N6 relay authorization invariant

Any address may relay approval, finalization, guardian cancellation or expiry.
The account supplies the chain ID, its own address and its immutable EntryPoint.
It reconstructs the relevant digest during each call. The sender has no authority,
even if it is the account, EntryPoint or a guardian operator. A rejected call
changes no state and emits no events. All four actions share the execution
reentrancy guard. Relayers need only public material and signatures.

`recoveryState()` returns `(uint64 recoveryNonce, bytes32 queuedDigest, uint48 executeAfter, uint48 queuedValidUntil)`.
The nonce starts at zero. The last three values are zero whenever the queue is empty.
Under `R = keccak256(abi.encode(account, keccak256("QuantumSafe.Recovery.v1")))`,
`R+0` packs the nonce and both times, `R+1` holds the digest, and mappings at
`R+2` and `R+3` store the first verified guardian key hash per request or cancellation
digest. A second distinct key transitions immediately. Each terminal action clears
the queue and its winning approval. Successful guardian cancellation also clears
its winning cancellation vote. Unmatched first votes have no cleanup entry.
Their signed nonce or snapshot prevents reuse after invalidation.

## Request and approval

The relay takes a `RecoveryRequest` and the Guardian index. The index locates the configured key. Count approvals by verified `pkHash`, once per digest and identity. Each approval verifies the configured algorithm, the Guardian set version, the current account snapshot and the validity window. In PQ both approval and final PoP are exclusively 2,420 B ML-DSA-44 signatures, with precomputed A/T corresponding to their registered or replacement keys.

The request digest uses these 17 ABI words for both Guardian approvals and replacement PoP.

```text
keccak256(abi.encode(
  keccak256("QuantumSafe.Recover.v1"),
  uint256 chainId, address account, address entryPoint,
  uint8 version, uint8 mode, bytes32 activeKeyId, uint64 policyEpoch,
  uint64 guardianSetVersion, uint64 recoveryNonce,
  uint8 targetSlot, bytes32 currentKeyHash, uint64 expectedPQKeyVersion,
  uint16 newAlgorithm, bytes32 newKeyHash, uint48 validAfter, uint48 validUntil
))
```

Use version 1, mode 3, slot 2 and algorithm `0x0101`. The active key ID, policy
epoch, guardian version, recovery nonce, current public key hash and PQ key version
must all match. The replacement hash must be nonzero and distinct from the main
key and all three guardians. The account rechecks the three guardian identities
and algorithms at approval and finalization.

The factory and account accept an immutable `uint48 recoveryDelay` in seconds
from 24 hours through 30 days. Deployment defaults to 48 hours. The approval
window must contain the current time and span at most 30 days. Different
requests can collect a first vote. Each credited vote emits `RecoveryApproved`.
The second distinct approval sets `executeAfter = block.timestamp + recoveryDelay`
and emits `RecoveryQueued` only if `validUntil >= executeAfter + 24 hours`.
Failure preserves the first vote. No further approval is accepted while queued.
Delays above 29 days cannot satisfy both constraints. A 29-day delay requires
the second approval at the very start of a full 30-day window.

## Complete, cancel or expire

- **Finalize** with the same 17-word digest and a current snapshot in the closed
  interval `[executeAfter, validUntil]`. Both storage modes require exactly 1,312
  public key bytes with `keccak256(material) == newKeyHash`, ready A/T and a
  2,420-byte ML-DSA-44 PoP by the replacement key over this digest. Mode A
  persists the bytes. Both modes update the key hash and A/T hashes, increment
  the PQ key version and policy epoch, preserve the key ID and PQ mode, leave
  the ECDSA signer zero and emit `RecoveryFinalized`.
- **Guardian cancellation** requires two distinct current guardian keys signing
  the same 13-word digest below. Each signature is 2,420-byte ML-DSA-44.
  The cancellation has its own inclusive validity window of at most 30 days.
  A reconfigured set can cancel an older queue using the current set version,
  active key ID and policy epoch. The main key is unnecessary.
- **Policy cancellation** uses management operation `RECOVERY_CANCEL = 5`,
  domain `QuantumSafe.RecoveryCancel.v1` and exactly
  `abi.encode(bytes32 queuedDigest, uint64 recoveryNonce)` as payload. The
  UserOp hash commits to the payload. EntryPoint validation checks canonical
  encoding, policy and signature without reading guardian or recovery storage.
  Execution rechecks policy, queue and nonce. Either cancellation route emits
  `RecoveryCancelled`.
- **Expiry** requires the original request, a locally reconstructed matching
  digest and `block.timestamp > queuedValidUntil`. No fresh policy snapshot
  or signature is required. Expiry emits `RecoveryExpired`.

Each terminal action consumes the nonce once. Changes to the main key, policy or
guardian set invalidate old approval and completion snapshots without removing
the queue. Counters use checked arithmetic.

### Guardian cancellation digest

```text
keccak256(abi.encode(
  keccak256("QuantumSafe.RecoverCancel.v1"),
  uint256 chainId, address account, address entryPoint,
  uint8 version, uint8 mode, bytes32 activeKeyId, uint64 policyEpoch,
  uint64 guardianSetVersion, uint64 recoveryNonce, bytes32 queuedRecoveryDigest,
  uint48 validAfter, uint48 validUntil
))
```

## Mode-specific recovery and effective strength

| Mode | Replaceable key | Recovery constraint |
|---|---|---|
| Legacy (future M5) | ECDSA in slot 1 | Retain Legacy mode and the separate candidate record. |
| Hybrid (future M5) | Exactly one missing slot | Retain Hybrid and the other current key. Ordinary dual-signature transactions cannot proceed while one key is unavailable. Two Guardians and the delay allow replacement of that single slot. |
| PQ (implemented) | ML-DSA-44 in slot 2 | Two different ML-DSA Guardian identities are mandatory. The ECDSA main slot stays zero. |

Independent Guardian operators must control the three keys. Effective recovery protection is `min(main-key policy, Guardian threshold scheme)`. Two compromised Guardian identities can authorize recovery, subject to the delay and cancellation paths. The Phase 9R suite covers threshold, deduplication, competing requests, timelock boundaries, both cancellation paths and expiry. [Architecture](architecture.md#guardian-recovery) · [Migration](migration.md)
