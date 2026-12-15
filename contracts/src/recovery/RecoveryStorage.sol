// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IRecoveryManager} from "./IRecoveryManager.sol";

/// @dev Account-local, execution only. R = keccak256(abi.encode(account, DOMAIN)).
/// R+0 packs nonce, executeAfter and validUntil (low to high). R+1 holds the queued digest.
/// R+2 and R+3 are mappings keyed by Recover and RecoverCancel digest respectively.
/// Only the first verified identity is needed: a distinct second vote immediately transitions.
/// Losing first votes can remain, but their signed nonce/snapshot can never be reused.
library RecoveryStorage {
    bytes32 private constant DOMAIN = keccak256("QuantumSafe.Recovery.v1");

    struct State {
        uint64 nonce;
        uint48 executeAfter;
        uint48 validUntil;
        bytes32 queued;
        mapping(bytes32 => bytes32) firstApproval;
        mapping(bytes32 => bytes32) firstCancellation;
    }

    function state() internal view returns (State storage s) {
        bytes32 slot = keccak256(abi.encode(address(this), DOMAIN));
        assembly ("memory-safe") {
            s.slot := slot
        }
    }

    /// @dev Inclusive 24 hours to 29 days. Reserve one day of the 30-day request window.
    function checkDelay(uint48 delay) internal pure {
        if (delay < 1 days || delay > 29 days) revert IRecoveryManager.InvalidRecoveryDelay();
    }

    function requireQueue(State storage s, bytes32 digest, uint64 nonce) internal view {
        if (s.queued == 0) revert IRecoveryManager.RecoveryNotQueued();
        if (s.queued != digest || s.nonce != nonce) revert IRecoveryManager.RecoveryDigestMismatch();
    }

    function consume(State storage s) internal {
        ++s.nonce;
        delete s.firstApproval[s.queued];
        delete s.queued;
        delete s.executeAfter;
        delete s.validUntil;
    }
}
