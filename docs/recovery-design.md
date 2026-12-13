# QuantumSafe Guardian recovery design

**Spec §7.1 security assumption.** Migration relies on the ECDSA private key still being uncompromised at migration time. PoP demonstrates possession of the new key. A party who already controls Legacy ECDSA can authorize an attacker-chosen key. The design makes no safe migration or recovery guarantee after such compromise, including harvest-now-decrypt-later scenarios. [Threat model §10.4](threat-model.md#104-威胁方与残余影响)

## Phase 6 delivery boundary

The account implements Guardian configuration and the on-chain PQ gate. The two strongly typed `IRecoveryManager` entries `approvePQRecovery` and `finalizePQRecovery` deterministically revert `RecoveryNotImplemented()` for valid ABI calls. Approval, queuing, timing, cancellation, expiry and finalization below specify future recovery execution.

Three account-local records live at `G + 1 + 4*i` for `i = 0, 1, 2`, under `G = keccak256(abi.encode(account, keccak256("QuantumSafe.GuardianRegistry.v1")))`. Each contains a public-key hash, packed algorithm and ECDSA address metadata, and ML-DSA A/T code hashes. The version lives at `G + 0`. Every successful configuration verifies new Guardian PoP, preserves distinct identities and increments both the Guardian set version and policy epoch. The PQ migration gate requires all three to be configured, distinct, separate from the active key, and ML-DSA-44. PQ configuration continues to enforce the algorithm requirement. Account validation reads only the active policy and key slots under `S`.

The account intentionally allows reconfiguring the same `guardianIndex` with the same `pkHash` given valid current-policy authorization and a valid fresh Guardian PoP. This increments both `guardianSetVersion` and `policyEpoch`, invalidating old recovery snapshots even when the Guardian identity is unchanged. `ROTATE` rejects a same-key no-op rotation.

## Future relay authorization invariant

Anyone may relay `approvePQRecovery` or `finalizePQRecovery`. On **every call**, before any state change, the future implementation **MUST** reconstruct and verify the full 17-word `QuantumSafe.Recover.v1` digest defined below. The account itself supplies `chainId`, `account` and `entryPoint` from its execution context and configuration. It MUST check the request against the current snapshot and verify the proof over that digest on the spot.

- `approvePQRecovery` MUST verify the configured Guardian's ML-DSA-44 signature for the selected index before crediting an approval.
- `finalizePQRecovery` MUST match the queued digest and verify the replacement key's ML-DSA-44 proof of possession (PoP) before installing that key.

Never authorize by `msg.sender` or omit domain binding. Before Phase 9 or the start of Option A, whichever comes first, synchronize `IRecoveryManager.sol` NatSpec and negative tests with this invariant. Cover sender-only attempts, missing or substituted domain fields, stale snapshots, invalid Guardian signatures and invalid replacement PoPs. Each rejection must leave recovery state unchanged.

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

Use version 1, Legacy key ID zero, and a finite approval and execution window. Different requests may gather a first approval. The second valid identity atomically queues the unique digest at the current `recoveryNonce` and sets `executeAfter = block.timestamp + recoveryDelay`. The account determines the delay independently of the relay. The request must remain valid through `executeAfter`. Once queued, competing requests using that nonce cannot acquire the slot. Emit `RecoveryApproved` after each credited approval and `RecoveryQueued` with the digest, nonce, execution time and expiry when the threshold is met.

## Complete, cancel or expire

- Anyone can relay completion at or after `executeAfter` and through the signed expiry. Recheck the queued digest, nonce, current mode, epoch, Guardian version, bound current key and target version. Verify the replacement material, hash and PoP. For ML-DSA, require valid pre-deployed A/T. Atomically install the one replacement, increment the epoch and increment the PQ key version when replacing the PQ key. Preserve the mode and stable PQ key ID. Clear the queue, consume the recovery nonce once and emit `RecoveryFinalized`.
- The current ordinary policy or two distinct currently configured Guardians can authorize cancellation. The signers commit to the queued digest and nonce plus the current authorization snapshot. Count Guardian cancellations by verified distinct `pkHash` against the current Guardian set. The second valid identity cancels atomically. During loss of a required main key the Guardian majority provides the cancellation path. Clear the queue, consume the nonce once and emit `RecoveryCancelled`.
- After the signed deadline, any relay can clear the expired request and consume its nonce once. Emit `RecoveryExpired`. Mode, key and Guardian changes invalidate prior approval and completion snapshots. The queued request can still be cleared by valid cancellation or expiry. Scope approval state to the nonce and digest so old approvals cannot apply to a later request.

The cancellation ABI binds the current signing context, action and queued request. `validAfter` and `validUntil` define the cancellation signature's own time window.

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

Independent Guardian operators must control the three keys. Effective recovery protection is `min(main-key policy, Guardian threshold scheme)`. Two compromised Guardian identities can authorize recovery, subject to the delay and cancellation paths. Tests for future execution cover threshold, deduplication, competing requests, timelock boundaries, both cancellation paths, expiry and single-key Hybrid recovery. [Architecture](architecture.md#guardian-recovery) · [Migration](migration.md)
