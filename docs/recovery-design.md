# QuantumSafe Guardian recovery design

**Spec §7.1 security assumption.** Migration relies on the ECDSA private key still being uncompromised at migration time. PoP demonstrates possession of the new key. A party who already controls Legacy ECDSA can authorize an attacker-chosen key. The design makes no safe migration or recovery guarantee after such compromise, including harvest-now-decrypt-later scenarios. [Threat model §10.4](threat-model.md#104-威胁方与残余影响)

## Phase 9R scope

[ADR-014](adr/ADR-014.md) covers Legacy, Hybrid and PQ recovery in ABI v2.
The PQ in the relay names is historical. Selectors, static tuples and version 1
digests are unchanged. The contract, SDK and gas-only relayer support all modes.
The live web demo and bridge support the same three modes. The daemon signs
ML-DSA-44 guardian votes in every mode and replacement proofs only for slot 2.
For slot 1 the bridge loads the replacement by address from the local CLI
keystore, signs the queued recovery digest without a personal-message prefix
and verifies the recovered address before submitting the proof.

Configure **three distinct ML-DSA-44 guardians before losing a main key**.
An empty slot or ECDSA guardian blocks recovery in every mode. Reconfigure using
the ordinary policy while the required main keys are available. Guardian hashes
must differ from the packed signer hash and any registered PQ hash, including
a Legacy candidate. Two distinct ML-DSA-44 signatures are required to queue or
to cancel by guardians. There is no ECDSA guardian authorization path.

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

Phase 9S accepts the cost of retaining losing first votes and unfinished
cancellations. Creating each entry requires a current guardian's valid ML-DSA-44
signature over a distinct digest. The submitter pays for one mapping slot per
entry. Storage grows linearly with distinct signed requests. No operation
scans history. Direct digest lookups have constant cost, so accumulated entries
do not affect gas or liveness for other operations.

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

Version 1 binds the current mode, policy epoch, nonzero guardian set version,
recovery nonce, active ID and PQ key version. The active ID is zero in Legacy
even with a registered candidate. Hybrid and PQ require the ready registry key ID.
The PQ version is zero only for Legacy without a registered key. Slot 1 uses
algorithm `0x0001` and `keccak256(abi.encodePacked(ecdsaSigner))` as its current
hash. Slot 2 uses `0x0101` and the ready PQ hash. The new hash must be nonzero
and distinct from both main-key hashes and all three guardians. Approval and
finalization independently recheck these constraints.

A recovery at nonce `2^64 - 2` can complete. At `2^64 - 1` approvals revert with
`RecoverySnapshotMismatch` before crediting any vote. This preserves the digest
encoding for the maximum-width vector and prevents an unconsumable queue.
A max-nonce queue injected into storage can still panic with arithmetic overflow
(0x11) on consumption. Approvals cannot produce that state.

The factory and account accept an immutable `uint48 recoveryDelay` in seconds
from 24 hours through 29 days. Deployment defaults to 48 hours. The approval
window must contain the current time and span at most 30 days. Different
requests can collect a first vote. Each credited vote emits `RecoveryApproved`.
The second distinct approval sets `executeAfter = block.timestamp + recoveryDelay`
and emits `RecoveryQueued` only if `validUntil >= executeAfter + 24 hours`.
Failure preserves the first vote. No further approval is accepted while queued.
Delays above 29 days cannot satisfy both constraints. A 29-day delay requires
the second approval at the very start of a full 30-day window. Keep practical
deployments well below this ceiling. Phase 9S rejects larger delays at deployment
and in SDK builders. The CREATE2 addresses change with the account creation code.

## Complete, cancel or expire

- **Finalize** with the same 17-word digest and a current snapshot in the closed
  interval `[executeAfter, validUntil]`. Both storage modes check
  `keccak256(material) == newKeyHash`. Slot 1 requires exactly 20 bytes for a
  different nonzero address and a 65-byte ECDSA PoP with v of 27 or 28 and low s.
  The whole PQ record stays untouched. Slot 2 requires 1,312 bytes, ready A/T
  and a 2,420-byte ML-DSA-44 PoP. Both storage modes update the PQ hash and
  A/T code hashes and increment the PQ version. Mode A also stores the key copy.
  The signer and PQ key ID stay unchanged. Both paths retain the policy mode,
  advance the epoch once and emit `RecoveryFinalized`.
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
  Legacy uses ECDSA, Hybrid requires both signatures and PQ uses ML-DSA-44.
  Execution rechecks policy, queue and nonce. Either cancellation route emits
  `RecoveryCancelled`.
- **Expiry** requires the original request, a locally reconstructed matching
  digest and `block.timestamp > queuedValidUntil`. No fresh policy snapshot
  or signature is required. Expiry emits `RecoveryExpired`.

Each terminal action consumes the nonce once. Changes to the main key, policy or
guardian set invalidate old approval and completion snapshots without removing
the queue. Counters use checked arithmetic.

### Error precedence

After structural, window, snapshot, nonce and guardian index checks, approval
rejects a queued request, a repeat first signer or insufficient time for a
second vote, in that order, before calling the ML-DSA validator. The contract
only credits a vote after verifying the proof.

After ABI, window and snapshot checks, finalization checks for a queue,
matching digest and nonce, then the timelock, before inspecting material,
A/T or proof. Guardian cancellation checks its own window and current snapshot,
then queue and commitment before verifying the guardian proof. An absent queue
therefore returns `RecoveryNotQueued` even with an empty proof. A wrong commitment
returns `RecoveryDigestMismatch` and an early matching finalize returns
`RecoveryTooEarly`. Cancellation does not wait for the timelock.

### Guardian cancellation digest

For guardian cancellation in any mode, supply the original public `queuedRequest` alongside
`cancelRequest`. The signer recomputes its 17-word commitment and checks the
mode and nonce. It rejects the current and replacement key handles for both
guardian actions. Only the matching replacement handle can sign a slot 2 PoP.
The extra preimage stays off chain. The guardian cancellation digest still uses
13 words. A change to an ECDSA guardian in Legacy or Hybrid blocks guardian
cancellation and invalidates finalization. The current policy can cancel, or
anyone can expire the queue after the deadline.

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
| Legacy | ECDSA in slot 1 | Retain Legacy mode and the separate candidate record. |
| Hybrid | Exactly one missing slot | Retain Hybrid and the other current key. Ordinary dual-signature transactions cannot proceed while one key is unavailable. Two Guardians and the delay allow replacement of that single slot. |
| PQ | ML-DSA-44 in slot 2 | Two different ML-DSA Guardian identities are mandatory. The ECDSA main slot stays zero. |

Recovering both Hybrid keys takes two independent queues. Finalize one slot,
refresh the snapshot including the new epoch and nonce, collect two new approvals
and wait through the second delay. No request replaces both keys at once.

Independent Guardian operators must control the three keys. Effective recovery protection is `min(main-key policy, Guardian threshold scheme)`. Two compromised Guardian identities can authorize recovery, subject to the delay and cancellation paths. The Phase 9R suite covers threshold, deduplication, competing requests, timelock boundaries, both cancellation paths and expiry. [Architecture](architecture.md#guardian-recovery) · [Migration](migration.md)

## Static analysis

Use Foundry 1.5.1, solc 0.8.30 and `slither-analyzer==0.11.6`. From `contracts/`
in PowerShell with both tools on PATH, run `./script/slither.ps1`. On Windows
with Foundry in WSL under root and native Foundry on PATH for `forge config`,
use `./script/slither.ps1 -Wsl -Slither <path-to-slither.exe> -Report <new-json-path>`.
Each run compiles fresh source-only build info under `cache/`. The pinned config
filters dependencies, scripts and tests. The command fails on analysis errors
or high-impact detections. Review every reported finding before acceptance.
