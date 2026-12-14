// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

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

    constructor() {
        _mockSetup();
        _reset();
    }

    function _reset() private {
        pending = _request(keccak256(_key(uint256(nonce) + 11)));
        earliest = 0;
        first = 0;
        veto = 0;
    }

    function step(uint8 action, uint8 index) external {
        R.RecoveryRequest memory r = pending;
        uint8 i = index % 3;
        uint8 choice = action % 10;
        bool active = block.timestamp <= r.validUntil;
        bool queued = earliest != 0;
        if (choice < 4) {
            bool enough = first == 0 || block.timestamp + 3 days <= r.validUntil;
            if (queued || !active || first == i + 1 || !enough) {
                _reject(_vote(r, i), 0);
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
            bytes memory data =
                abi.encodeCall(R.finalizePQRecovery, (r, _key(uint256(nonce) + 11), _sig(r.newKeyHash, _digest(r))));
            if (!queued || !active || block.timestamp < earliest) {
                _reject(data, 0);
            } else {
                _send(data);
                assertEq(account.registryState().publicKeyHash, r.newKeyHash);
                ++completed;
                ++nonce;
                _reset();
            }
        } else if (choice == 7) {
            if (!queued || active) {
                _reject(_expire(r), 0);
            } else {
                _send(_expire(r));
                ++nonce;
                _reset();
            }
        } else {
            bytes memory data = _veto(_cancel(r), i);
            if (!queued || !active || veto == i + 1) {
                _reject(data, 0);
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
        assertEq(account.registryState().mode, 3);
        assertEq(account.registryState().ecdsaSigner, address(0));
        assertEq(account.registryState().policyEpoch, 8 + completed);
        assertEq(account.registryState().keyVersion, 1 + completed);
        assertEq(account.registryState().keyId, account.derivedKeyId());
    }
}

contract Phase9RecoveryInvariantTest is RecoveryFixture {
    RecoveryHandler private handler;

    function setUp() public {
        handler = new RecoveryHandler();
        bytes4[] memory selectors = new bytes4[](1);
        selectors[0] = RecoveryHandler.step.selector;
        targetSelector(FuzzSelector(address(handler), selectors));
        targetContract(address(handler));
    }

    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 32
    /// forge-config: default.invariant.fail-on-revert = true
    function invariant_ThresholdClockAndSingleConsumption() public view {
        handler.checkModel();
    }
}
