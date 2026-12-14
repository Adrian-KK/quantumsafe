// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {StorageMode, LEGACY, HYBRID, PQ} from "../src/registry/AccountPolicy.sol";
import {RecoveryFixture} from "./helpers/RecoveryFixture.sol";
import {IRecoveryManager as R} from "../src/recovery/IRecoveryManager.sol";

/// @dev Independent two-vote model. Only the handler can transition the account.
/// The modeled signer binds the key and message, the crypto suite uses actual ML-DSA.
contract RecoveryHandler is RecoveryFixture {
    R.RecoveryRequest private pending;
    uint64 private nonce;
    uint64 private completed;
    uint48 private earliest;
    uint8 private first;
    uint8 private veto;

    bool private competitorVoted;
    uint8 private immutable mode;
    address private signer;
    bytes32 private pqHash;

    constructor(uint8 policy, uint8 slot) {
        mode = policy;
        _mockMode(policy, slot, StorageMode.A);
        signer = mode == PQ ? address(0) : vm.addr(OWNER_KEY);
        pqHash = keccak256(_key(10));
        _reset();
    }

    function _reset() private {
        pending = _request(keccak256(_material(target, uint256(nonce) + 11)));
        competitorVoted = false;
        earliest = 0;
        first = 0;
        veto = 0;
    }

    function step(uint8 action, uint8 index) external {
        R.RecoveryRequest memory r = pending;
        uint8 i = index % 3;
        uint8 choice = action % 11;
        bool active = block.timestamp <= r.validUntil;
        bool queued = earliest != 0;
        if (choice < 4) {
            bool enough = first == 0 || block.timestamp + 3 days <= r.validUntil;
            if (queued || !active || first == i + 1 || !enough) {
                _reject(
                    _vote(r, i),
                    !active
                        ? R.InvalidRecoveryWindow.selector
                        : queued
                            ? R.RecoveryAlreadyQueued.selector
                            : first == i + 1
                                ? R.DuplicateRecoveryApproval.selector
                                : R.InsufficientRecoveryWindow.selector
                );
            } else {
                _send(_vote(r, i));
                if (first == 0) first = i + 1;
                else earliest = uint48(block.timestamp + 2 days);
            }
        } else if (choice == 4) {
            vm.warp(block.timestamp + (uint256(index) % 9) * 12 hours);
        } else if (choice == 5) {
            vm.warp(uint256(r.validUntil) + 1);
        } else if (choice == 6) {
            bytes memory data = _finishWith(r, uint256(nonce) + 11);
            if (!queued || !active || block.timestamp < earliest) {
                _reject(
                    data,
                    !active
                        ? R.InvalidRecoveryWindow.selector
                        : !queued ? R.RecoveryNotQueued.selector : R.RecoveryTooEarly.selector
                );
            } else {
                _send(data);
                if (target == 1) signer = vm.addr(uint256(nonce) + 11);
                else pqHash = r.newKeyHash;
                ++completed;
                ++nonce;
                _reset();
            }
        } else if (choice == 7) {
            if (!queued || active) {
                _reject(_expire(r), !queued ? R.RecoveryNotQueued.selector : R.RecoveryNotExpired.selector);
            } else {
                _send(_expire(r));
                ++nonce;
                _reset();
            }
        } else if (choice == 10) {
            // A different digest can hold a first vote, never complete while the winner is queued.
            r.newKeyHash = keccak256(_material(target, uint256(nonce) + 1000));
            if (!active || queued || competitorVoted) {
                _reject(
                    _vote(r, queued ? 1 : 0),
                    !active
                        ? R.InvalidRecoveryWindow.selector
                        : queued ? R.RecoveryAlreadyQueued.selector : R.DuplicateRecoveryApproval.selector
                );
            } else {
                _send(_vote(r, 0));
                competitorVoted = true;
            }
        } else {
            bytes memory data = _veto(_cancel(r), i);
            if (!queued || !active || veto == i + 1) {
                _reject(
                    data,
                    !active
                        ? R.InvalidRecoveryWindow.selector
                        : !queued ? R.RecoveryNotQueued.selector : R.DuplicateRecoveryApproval.selector
                );
            } else {
                _send(data);
                if (veto == 0) {
                    veto = i + 1;
                } else {
                    ++nonce;
                    _reset();
                }
            }
        }
        // An unqueued request can age out. Start a different signed window at the same nonce.
        if (earliest == 0 && block.timestamp > pending.validUntil) _reset();
    }

    function checkModel() external view {
        (uint64 n, bytes32 queued, uint48 when, uint48 until) = account.recoveryState();
        assertEq(n, nonce);
        assertEq(when, earliest);
        assertEq(queued, earliest == 0 ? bytes32(0) : _digest(pending));
        assertEq(until, earliest == 0 ? 0 : pending.validUntil);
        if (earliest != 0) {
            assertGt(first, 0);
            assertGe(earliest, pending.validAfter + 2 days);
            assertGe(until, earliest + 1 days);
        }
        assertEq(account.registryState().mode, mode);
        assertEq(account.registryState().ecdsaSigner, signer);
        assertEq(account.registryState().publicKeyHash, pqHash);
        assertEq(account.registryState().policyEpoch, 8 + completed);
        assertEq(account.registryState().keyVersion, target == 1 ? 1 : 1 + completed);
        assertEq(account.registryState().keyId, account.derivedKeyId());
    }
}

abstract contract RecoveryInvariant is RecoveryFixture {
    RecoveryHandler internal handler;

    function _setupHandler(uint8 mode, uint8 slot) internal {
        handler = new RecoveryHandler(mode, slot);
        bytes4[] memory selectors = new bytes4[](1);
        selectors[0] = RecoveryHandler.step.selector;
        targetSelector(FuzzSelector(address(handler), selectors));
        targetContract(address(handler));
    }
}

contract Phase9RecoveryInvariantTest is RecoveryInvariant {
    function setUp() public {
        _setupHandler(PQ, 2);
    }

    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 32
    /// forge-config: default.invariant.fail-on-revert = true
    function invariant_ThresholdClockAndSingleConsumption() public view {
        handler.checkModel();
    }
}

contract Phase9RecoveryInvariantLegacyTest is RecoveryInvariant {
    function setUp() public {
        _setupHandler(LEGACY, 1);
    }

    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 32
    /// forge-config: default.invariant.fail-on-revert = true
    function invariant_ThresholdClockAndSingleConsumption() public view {
        handler.checkModel();
    }
}

contract Phase9RecoveryInvariantHybridECDSATest is RecoveryInvariant {
    function setUp() public {
        _setupHandler(HYBRID, 1);
    }

    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 32
    /// forge-config: default.invariant.fail-on-revert = true
    function invariant_ThresholdClockAndSingleConsumption() public view {
        handler.checkModel();
    }
}

contract Phase9RecoveryInvariantHybridPQTest is RecoveryInvariant {
    function setUp() public {
        _setupHandler(HYBRID, 2);
    }

    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 32
    /// forge-config: default.invariant.fail-on-revert = true
    function invariant_ThresholdClockAndSingleConsumption() public view {
        handler.checkModel();
    }
}
