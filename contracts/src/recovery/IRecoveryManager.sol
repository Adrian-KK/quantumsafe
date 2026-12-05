// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// @notice Interface for the planned PQ-only recovery relay. Phase 6 implements the fail-closed placeholder.
interface IRecoveryManager {
    error RecoveryNotImplemented();
    error PQGuardiansNotReady();
    error PQGuardianRequired();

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

    /// @dev The future approval is exactly 2,420 bytes (ML-DSA-44). The placeholder always reverts.
    function approvePQRecovery(RecoveryRequest calldata request, uint8 guardianIndex, bytes calldata mldsaApproval)
        external;

    /// @dev The future proof is exactly 2,420 bytes (ML-DSA-44). The placeholder always reverts.
    function finalizePQRecovery(RecoveryRequest calldata request, bytes calldata newKeyPoP) external;
}
