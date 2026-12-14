// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IEntryPoint} from "@account-abstraction/interfaces/IEntryPoint.sol";
import {QuantumSafeAccount} from "../src/account/QuantumSafeAccount.sol";
import {IRecoveryManager as R} from "../src/recovery/IRecoveryManager.sol";
import {StorageMode} from "../src/registry/AccountPolicy.sol";
import {KeyRegistryStorage as Keys} from "../src/registry/KeyRegistryStorage.sol";
import {GuardianStorage as Guardians} from "../src/registry/GuardianStorage.sol";
import {MockMLDSAValidator} from "./helpers/MockMLDSAValidator.sol";
import {RecoveryFixture} from "./helpers/RecoveryFixture.sol";

contract Phase9RecoveryDigestsTest is RecoveryFixture {
    function _hex(string memory json, string memory path) private pure returns (uint256) {
        return vm.parseUint(string.concat("0x", vm.parseJsonString(json, path)));
    }

    function testProductionRecoveryDigests() public {
        string memory json = vm.readFile("test/fixtures/phase9-recovery-digests.json");
        uint256 count;
        while (true) {
            string memory root = string.concat("$[", vm.toString(count), "]");
            if (!vm.keyExistsJson(json, root)) break;
            _vector(json, root);
            ++count;
        }
        assertEq(count, 12);
    }

    // Seed the snapshot at the vector address, preserving the account's immutable EntryPoint.
    // The mock verifies a proof bound to the fixture digest. The account independently
    // reconstructs the digest and indexes its first vote by that exact bytes32.
    function _vector(string memory json, string memory root) private {
        vm.chainId(_hex(json, string.concat(root, ".context.chainId")));
        address target =
            vm.parseAddress(string.concat("0x", vm.parseJsonString(json, string.concat(root, ".context.account"))));
        address ep =
            vm.parseAddress(string.concat("0x", vm.parseJsonString(json, string.concat(root, ".context.entryPoint"))));
        QuantumSafeAccount template = new QuantumSafeAccount(
            address(1), IEntryPoint(ep), StorageMode.A, bytes32(uint256(7)), new MockMLDSAValidator(), 48 hours
        );
        vm.etch(target, address(template).code);
        account = QuantumSafeAccount(payable(target));
        k = uint256(Keys.baseSlot(target));
        g = uint256(Guardians.baseSlot(target));
        base = uint256(keccak256(abi.encode(target, keccak256("QuantumSafe.Recovery.v1"))));
        bool cancel = vm.keyExistsJson(json, string.concat(root, ".cancelRequest"));
        string memory p = string.concat(root, cancel ? ".cancelRequest." : ".request.");
        R.RecoveryRequest memory r;
        r.version = uint8(vm.parseJsonUint(json, string.concat(p, "version")));
        r.mode = uint8(vm.parseJsonUint(json, string.concat(p, "mode")));
        r.activeKeyId = bytes32(_hex(json, string.concat(p, "activeKeyId")));
        r.policyEpoch = uint64(_hex(json, string.concat(p, "policyEpoch")));
        r.guardianSetVersion = uint64(_hex(json, string.concat(p, "guardianSetVersion")));
        r.recoveryNonce = uint64(_hex(json, string.concat(p, "recoveryNonce")));
        r.validAfter = uint48(vm.parseJsonUint(json, string.concat(p, "validAfter")));
        r.validUntil = uint48(vm.parseJsonUint(json, string.concat(p, "validUntil")));
        vm.warp(r.validAfter);
        if (r.mode != 3) _store(k, bytes32(uint256(uint160(0x1111111111111111111111111111111111111111))));
        _store(k + 1, bytes32((uint256(r.policyEpoch) << 8) | r.mode));
        _store(k + 2, r.activeKeyId);
        _store(g, bytes32(uint256(r.guardianSetVersion)));
        for (uint256 i; i < 3; ++i) {
            _store(g + 1 + 4 * i, keccak256(_key(i)));
            _store(g + 2 + 4 * i, bytes32(uint256(0x10101)));
        }
        bytes32 expected = bytes32(_hex(json, string.concat(root, ".digest")));
        assertEq(_first(expected, cancel), bytes32(0));
        bytes memory proof = _proof(0, expected);
        if (cancel) {
            bytes32 queued = bytes32(_hex(json, string.concat(p, "queuedRecoveryDigest")));
            if (r.mode != 1) {
                _store(k + 3, keccak256(_key(10)));
                _store(k + 4, bytes32(uint256(1 << 72 | 1)));
            }
            _store(base, bytes32(uint256(r.recoveryNonce) | (uint256(r.validUntil) << 112)));
            _store(base + 1, queued);
            R.RecoveryCancelRequest memory c = R.RecoveryCancelRequest(
                r.version,
                r.mode,
                r.activeKeyId,
                r.policyEpoch,
                r.guardianSetVersion,
                r.recoveryNonce,
                queued,
                r.validAfter,
                r.validUntil
            );
            account.approveRecoveryCancellation(c, 0, proof);
        } else {
            r.targetSlot = uint8(vm.parseJsonUint(json, string.concat(p, "targetSlot")));
            r.currentKeyHash = bytes32(_hex(json, string.concat(p, "currentKeyHash")));
            r.expectedPQKeyVersion = uint64(_hex(json, string.concat(p, "expectedPQKeyVersion")));
            r.newAlgorithm = uint16(vm.parseJsonUint(json, string.concat(p, "newAlgorithm")));
            r.newKeyHash = bytes32(_hex(json, string.concat(p, "newKeyHash")));
            if (r.expectedPQKeyVersion != 0) {
                _store(k + 3, r.targetSlot == 2 ? r.currentKeyHash : keccak256(_key(10)));
                _store(k + 4, bytes32(uint256(1 << 72) | r.expectedPQKeyVersion));
            }
            _store(base, bytes32(uint256(r.recoveryNonce)));
            if (r.recoveryNonce == type(uint64).max) {
                // Keep the original width-limit digest vector while forbidding any vote at exhaustion.
                assertEq(keccak256(abi.encode(DOMAIN, block.chainid, target, ep, r)), expected);
                bytes32 beforeHash = _snapshot(expected, 0);
                _reject(abi.encodeCall(R.approvePQRecovery, (r, 0, proof)), R.RecoverySnapshotMismatch.selector);
                assertEq(_snapshot(expected, 0), beforeHash);
                return;
            }
            account.approvePQRecovery(r, 0, proof);
        }
        assertEq(_first(expected, cancel), account.guardianState(0).pkHash);
    }
}
