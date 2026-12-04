// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

interface IMLDSAValidator {
    /// @notice Reports the factory-derived A/T addresses and their observed runtime hashes.
    /// @dev Reverts if either runtime is missing or invalid.
    function inspectPrecomputed(bytes32 pkHash)
        external
        view
        returns (address aAddr, address tAddr, bytes32 aCodeHash, bytes32 tCodeHash);

    /// @notice Verifies a raw 32-byte digest with Pure ML-DSA-44 and an empty context.
    /// @dev Reverts on an invalid signature length or unavailable precomputation.
    ///      Returns false for an invalid signature against ready A/T.
    function verifyRegistered(bytes32 pkHash, bytes32 digest, bytes calldata signature) external view returns (bool);
}
