// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// @notice PQ recovery relay ABI v2. Digest version 1. No relay derives authority from msg.sender.
interface IRecoveryManager {
    error PQGuardiansNotReady();
    error PQGuardianRequired();
    error InvalidRecoveryDelay();
    error InvalidRecoveryVersion();
    error RecoveryModeMismatch();
    error RecoveryTargetMismatch();
    error RecoverySnapshotMismatch();
    error InvalidRecoveryWindow();
    error InsufficientRecoveryWindow();
    error RecoveryAlreadyQueued();
    error RecoveryNotQueued();
    error RecoveryDigestMismatch();
    error RecoveryTooEarly();
    error RecoveryNotExpired();
    error DuplicateRecoveryApproval();
    error InvalidGuardianApproval();
    error InvalidRecoveryMaterial();
    error InvalidRecoveryPoP();

    /// @dev Fields for QuantumSafe.Recover.v1, with chain, account and EntryPoint supplied by the account.
    ///      In PQ the request targets slot 2 and algorithm 0x0101 (ML-DSA-44).
    struct RecoveryRequest {
        uint8 version;
        uint8 mode;
        bytes32 activeKeyId;
        uint64 policyEpoch;
        uint64 guardianSetVersion;
        uint64 recoveryNonce;
        uint8 targetSlot;
        bytes32 currentKeyHash;
        uint64 expectedPQKeyVersion;
        uint16 newAlgorithm;
        bytes32 newKeyHash;
        uint48 validAfter;
        uint48 validUntil;
    }

    struct RecoveryCancelRequest {
        uint8 version;
        uint8 mode;
        bytes32 activeKeyId;
        uint64 policyEpoch;
        uint64 guardianSetVersion;
        uint64 recoveryNonce;
        bytes32 queuedRecoveryDigest;
        uint48 validAfter;
        uint48 validUntil;
    }

    event RecoveryApproved(bytes32 indexed digest, uint64 indexed nonce, bytes32 indexed guardianHash);
    event RecoveryQueued(bytes32 indexed digest, uint64 indexed nonce, uint48 executeAfter, uint48 validUntil);
    event RecoveryFinalized(
        bytes32 indexed digest, uint64 indexed nonce, uint8 targetSlot, bytes32 indexed newKeyHash, uint64 policyEpoch
    );
    event RecoveryCancelled(bytes32 indexed digest, uint64 indexed nonce);
    event RecoveryExpired(bytes32 indexed digest, uint64 indexed nonce);

    /// @notice Any relayer may submit a guardian vote. Never authorize by msg.sender.
    /// @dev N6: reconstruct all 17 Recover.v1 words using local chain, account and EntryPoint.
    /// Check the current snapshot and a 2,420-byte ML-DSA-44 signature over that digest.
    /// Count distinct verified key hashes. Rejection changes no state and emits no events.
    function approvePQRecovery(RecoveryRequest calldata request, uint8 guardianIndex, bytes calldata proof) external;

    /// @notice Any relayer may complete a queued recovery. Never authorize by msg.sender.
    /// @dev N6: reconstruct all 17 Recover.v1 words using local chain, account and EntryPoint.
    /// Match queue, snapshot and closed execution window. Bind the 1,312-byte key by keccak256
    /// even in Mode B and verify its 2,420-byte ML-DSA-44 PoP over that same digest.
    /// Rejection changes no state and emits no events.
    function finalizePQRecovery(
        RecoveryRequest calldata request,
        bytes calldata newKeyMaterial,
        bytes calldata newKeyPoP
    ) external;

    /// @notice Any relayer may submit a cancellation vote. Never authorize by msg.sender.
    /// @dev N6: reconstruct the 13 RecoverCancel.v1 words using local chain, account and EntryPoint.
    /// Bind the queued Recover.v1 digest, current snapshot and cancellation window. Verify each
    /// distinct current guardian's 2,420-byte ML-DSA-44 signature over the cancellation digest.
    /// Rejection changes no state and emits no events.
    function approveRecoveryCancellation(
        RecoveryCancelRequest calldata request,
        uint8 guardianIndex,
        bytes calldata proof
    ) external;

    /// @notice Any relayer may expire a queue. Never authorize by msg.sender.
    /// @dev N6: reconstruct all 17 Recover.v1 words using local chain, account and EntryPoint.
    /// Match the queued digest strictly after its signed deadline, without a fresh snapshot or proof.
    /// Rejection changes no state and emits no events.
    function expireRecovery(RecoveryRequest calldata request) external;

    /// @notice Any relayer can read the nonce and queue. The last three fields are zero when idle.
    /// @dev Read only. No msg.sender authorization, digest reconstruction or proof is needed.
    /// This entry never changes state or emits events, including on rejection.
    function recoveryState()
        external
        view
        returns (uint64 recoveryNonce, bytes32 queuedDigest, uint48 executeAfter, uint48 queuedValidUntil);
}
