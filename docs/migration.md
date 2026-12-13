# QuantumSafe migration

**Spec §7.1 security assumption.** The whole migration depends on the ECDSA private key remaining uncompromised until migration. A new ML-DSA proof of possession shows that its signer controls the new key. An attacker who already controls the ECDSA key can authorize registration and migration to an attacker-controlled key. QuantumSafe makes no safe migration or recovery guarantee after compromise, including harvest-now-decrypt-later scenarios. [Threat model §10.4](threat-model.md#104-威胁方与残余影响)

## Modes and authorizations

| Current mode | Execute | Migrate | Rotate | Configure Guardian |
|---|---|---|---|---|
| Legacy 1 | Current ECDSA | Current ECDSA plus candidate ML-DSA PoP to enter Hybrid | Current ECDSA authorizes slot 1. New ECDSA address signs PoP. | ECDSA or ML-DSA-44, with new Guardian PoP |
| Hybrid 2 | Current ECDSA AND ML-DSA | Dual authorization to enter PQ with three distinct ML-DSA Guardians | Dual authorization for slot 1 or 2. Replacement signs PoP. | ECDSA or ML-DSA-44, with new Guardian PoP |
| PQ 3 | Current ML-DSA | Terminal mode | Current ML-DSA authorizes slot 2. Replacement signs PoP. | ML-DSA-44 only, with new Guardian PoP |

The frozen op numbers are `EXECUTE=0`, `REGISTER=1`, `MIGRATE=2`, `ROTATE=3` and `GUARDIAN_CONFIG=4`. The codec defines five authorization domains and four management PoP domains. Validation verifies the current policy. Execution checks the same mode, epoch, key ID and payload rules again before applying management changes. [Cryptography](cryptography.md#管理操作域分离)

## Run the migration

1. Prepare A and T for the candidate ML-DSA-44 key at the fixed factory. Submit `REGISTER` from Legacy with the current ECDSA authorization and the candidate's registration PoP. For the first candidate use version 0. Legacy replacement uses another `REGISTER` with the stored candidate version. Check readiness, key ID, key version and epoch after execution.
2. Submit `MIGRATE(1,2)` with the ready candidate's ID, hash and version, plus the current Guardian set version. The candidate signs a migration PoP. The current ECDSA key signs the final UserOp after the PoP bytes and fees are set. Read back Hybrid mode, the advanced epoch and the retained candidate. Submit an ordinary Hybrid transaction with both current signatures.
3. Prepare A/T and configure three distinct ML-DSA-44 Guardian keys through individual `GUARDIAN_CONFIG` operations. Replace any ECDSA Guardian through the same operation. Use the current Guardian version and epoch for each operation. Verify both advance on success. Guardian identities must differ from the main keys.
4. Submit `MIGRATE(2,3)` with the current PQ key metadata and Guardian set version. Both active keys sign the same authorization. The PoP field is empty. Read back PQ mode, zero `S+0`, the retained ML-DSA record and the incremented epoch. Use the active ML-DSA key for subsequent transactions.

## Rotation and replay

Reconfiguring the same `guardianIndex` with the same `pkHash` is intentionally allowed. It requires valid current-policy authorization and a valid fresh Guardian PoP. Even though the identity stays the same, success increments both `guardianSetVersion` and `policyEpoch`, invalidating old recovery snapshots. In contrast, `ROTATE` rejects a same-key no-op rotation.

An ECDSA rotation replaces the address in `S+0`. An ML-DSA rotation requires pre-deployed A/T, retains `S+2` key ID and replaces the hash, version, ready metadata and A/T code hashes. It updates all 41 public-key words in Mode A. In Mode B the public-key copy remains empty. Both forms increment the epoch within the same mode. Before signing, check the current key hash, expected PQ key version, mode, epoch and replacement material.

Every signed UserOp binds its operation domain, chain, account, EntryPoint, nonce, time window and policy snapshot. Each independent PoP binds its operation domain, chain, account, key hash, target ID, version and epoch. Modifying PoP bytes after current-policy signing invalidates the authorization and preserves the EntryPoint nonce. If the current policy signs a bad PoP, execution reverts, with EntryPoint nonce and gas accounting following v0.7 semantics.

EntryPoint validates an entire bundle before execution. Two operations can validate against the same epoch. The first successful policy change advances it. The other operation then reports `PolicySnapshotMismatch()` during execution, leaving the first operation's account state intact.

Recovery execution is a fail-closed interface placeholder in this phase. [Recovery design](recovery-design.md)
