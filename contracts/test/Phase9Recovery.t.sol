// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {StorageMode, LEGACY, HYBRID, PQ} from "../src/registry/AccountPolicy.sol";
import {KeyRegistryStorage as Keys} from "../src/registry/KeyRegistryStorage.sol";
import {RecoveryFixture} from "./helpers/RecoveryFixture.sol";
import {IRecoveryManager as R} from "../src/recovery/IRecoveryManager.sol";
import {QuantumSafeAccount as QSAccount} from "../src/account/QuantumSafeAccount.sol";
import {GuardianStorage as G} from "../src/registry/GuardianStorage.sol";
import {CanonicalABI as ABI} from "../src/codec/CanonicalABI.sol";
import {ManagementCodec as M} from "../src/codec/ManagementCodec.sol";
import {SignatureEnvelopeCodec as Sig} from "../src/codec/SignatureEnvelopeCodec.sol";
import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {LegacyUserOp as Ops} from "./helpers/LegacyUserOp.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

abstract contract RecoveryCases is RecoveryFixture {
    function _badProofs(address sender, bytes memory proof) private {
        R.RecoveryRequest memory r = _r();
        _rejectAs(sender, abi.encodeCall(R.approvePQRecovery, (r, 0, proof)), R.InvalidGuardianApproval.selector);
        uint256 checkpoint = vm.snapshotState();
        _queue(r);
        vm.warp(block.timestamp + 48 hours);
        _rejectAs(
            sender,
            abi.encodeCall(R.finalizePQRecovery, (r, _material(target, 11), proof)),
            R.InvalidRecoveryPoP.selector
        );
        _rejectAs(
            sender,
            abi.encodeCall(R.approveRecoveryCancellation, (_cancel(r), 0, proof)),
            R.InvalidGuardianApproval.selector
        );
        assertTrue(vm.revertToStateAndDelete(checkpoint));
    }

    function _other(bytes32 digest) private {
        _reject(abi.encodeCall(R.approvePQRecovery, (_r(), 0, _proof(0, digest))), R.InvalidGuardianApproval.selector);
    }

    // Separate ABI widths, including the four local domain words.
    function _flip(bytes memory data, uint256 index, uint8 bit, bool cancel) private pure {
        uint16[17] memory recoverWidths = [
            uint16(256), 256, 160, 160, 8, 8, 256, 64, 64, 64, 8, 256, 64, 16, 256, 48, 48
        ];
        uint16[13] memory cancelWidths = [uint16(256), 256, 160, 160, 8, 8, 256, 64, 64, 64, 256, 48, 48];
        uint256 offset = bit % (cancel ? cancelWidths[index] : recoverWidths[index]);
        data[32 * index + 31 - offset / 8] ^= bytes1(uint8(2 ** (offset % 8)));
    }

    function _mutationError(uint256 i, bool cancel, uint48 start, uint48 end) private view returns (bytes4) {
        if (i == 4) return R.InvalidRecoveryVersion.selector;
        if (i == 5) return R.RecoveryModeMismatch.selector;
        if (i <= 9) return R.RecoverySnapshotMismatch.selector;
        if (cancel && i == 10) return R.RecoveryDigestMismatch.selector;
        if (!cancel && (i == 10 || i == 13)) return R.RecoveryTargetMismatch.selector;
        if (!cancel && (i == 11 || i == 12)) return R.RecoverySnapshotMismatch.selector;
        if (start > block.timestamp || end < block.timestamp || end - start > 30 days) {
            return R.InvalidRecoveryWindow.selector;
        }
        return R.InvalidGuardianApproval.selector;
    }

    function _mutate(uint256 i, uint8 bit) private {
        R.RecoveryRequest memory r = _r();
        bytes memory preimage = abi.encode(DOMAIN, block.chainid, address(account), EP, r);
        _flip(preimage, i, bit, false);
        // Always keep the submitted request valid to isolate the signature check.
        _other(keccak256(preimage));
        if (i < 4) return;
        (,,,, R.RecoveryRequest memory changed) =
            abi.decode(preimage, (bytes32, uint256, address, address, R.RecoveryRequest));
        _reject(
            abi.encodeCall(R.approvePQRecovery, (changed, 0, _proof(0, _digest(r)))),
            _mutationError(i, false, changed.validAfter, changed.validUntil)
        );
    }

    function _mutateCancel(R.RecoveryCancelRequest memory c, uint256 i, uint8 bit) private {
        bytes memory preimage = abi.encode(CANCEL, block.chainid, address(account), EP, c);
        _flip(preimage, i, bit, true);
        _reject(
            abi.encodeCall(R.approveRecoveryCancellation, (c, 1, _proof(1, keccak256(preimage)))),
            R.InvalidGuardianApproval.selector
        );
        if (i < 4) return;
        (,,,, R.RecoveryCancelRequest memory changed) =
            abi.decode(preimage, (bytes32, uint256, address, address, R.RecoveryCancelRequest));
        _reject(
            abi.encodeCall(R.approveRecoveryCancellation, (changed, 1, _proof(1, _cd(c)))),
            _mutationError(i, true, changed.validAfter, changed.validUntil)
        );
    }

    function testFuzz_RequestMutation(uint8 word, uint8 bit) public {
        _mutate(word % 17, bit);
    }

    function _reconfigure(uint8 i, uint256 tag) private {
        bytes memory key = _key(tag);
        bytes32 hash = keccak256(key);
        uint64 set = account.guardianSetVersion();
        bytes32 pop = keccak256(
            abi.encode(
                keccak256("QuantumSafe.GuardianConfig.v1.PoP"),
                block.chainid,
                address(account),
                hash,
                bytes32(uint256(i)),
                set,
                account.registryState().policyEpoch
            )
        );
        _execute(_op(M.GUARDIAN_CONFIG, abi.encode(set, i, uint16(0x101), hash, key, _sig(hash, pop))));
    }

    function _cancelBoth(R.RecoveryRequest memory r) private {
        R.RecoveryCancelRequest memory c = _cancel(r);
        _send(_veto(c, 0));
        _send(_veto(c, 2));
        _idle(r.recoveryNonce + 1);
        assertEq(_first(_cd(c), true), 0);
    }

    function _freshRecovery() private {
        R.RecoveryRequest memory fresh = _r();
        _queue(fresh);
        vm.warp(block.timestamp + 48 hours);
        _send(_finish(fresh));
        _idle(fresh.recoveryNonce + 1);
    }

    function _checkValidation(PackedUserOperation memory op) private {
        bytes32 hash = keccak256(op.callData);
        vm.record();
        vm.prank(EP);
        assertEq(account.validateUserOp(op, hash, 0), 0);
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(account));
        assertEq(writes.length, 0);
        assertGt(reads.length, 0);
        for (uint256 i; i < reads.length; ++i) {
            assertGe(uint256(reads[i]), k);
            assertLe(uint256(reads[i]), k + 4);
        }
    }

    function testPolicyCancel() public {
        R.RecoveryRequest memory r = _r();
        PackedUserOperation memory op = _op(5, abi.encode(_digest(r), r.recoveryNonce));
        _checkValidation(op);
        _queue(r);
        _checkValidation(op);
        vm.expectEmit(true, true, false, true, address(account));
        emit R.RecoveryCancelled(_digest(r), 0);
        vm.prank(EP);
        account.executeUserOp(op, keccak256(op.callData));
        _idle(1);
        _rejectAs(EP, abi.encodeCall(account.executeUserOp, (op, keccak256(op.callData))), R.RecoveryNotQueued.selector);
    }

    function testExpiryAfterReconfigurationThenFreshRecovery() public {
        R.RecoveryRequest memory r = _r();
        _queue(r);
        _reconfigure(0, 42);
        vm.warp(r.validUntil + 1);
        vm.expectEmit(true, true, false, true, address(account));
        emit R.RecoveryExpired(_digest(r), 0);
        _send(_expire(r));
        _idle(1);
        _freshRecovery();
    }

    function testRecoveryAfterGuardianReplacementAndCurrentSetCancel() public {
        R.RecoveryRequest memory r = _r();
        _queue(r);
        R.RecoveryCancelRequest memory old = _cancel(r);
        _send(_veto(old, 1));
        _reconfigure(0, 42);
        vm.warp(block.timestamp + 48 hours);
        _reject(_finish(r), R.RecoverySnapshotMismatch.selector);
        _reject(_veto(old, 2), R.RecoverySnapshotMismatch.selector);
        _cancelBoth(r);
        _freshRecovery();
    }

    function testDelayAndWindowEquality() public {
        R.RecoveryRequest memory r = _r();
        r.validUntil = r.validAfter + 3 days;
        _queue(r);
        vm.warp(r.validUntil);
        _send(_finish(r));
        _idle(1);
        assertEq(account.publicKeyCopy(), _key(target == 1 ? 10 : 11));
    }

    bool private callbackRan;

    function callback(R.RecoveryRequest calldata r) external {
        assertEq(msg.sender, address(account));
        bytes4 err = ReentrancyGuard.ReentrancyGuardReentrantCall.selector;
        _rejectAs(address(this), _vote(r, 2), err);
        _rejectAs(address(this), _finish(r), err);
        _rejectAs(address(this), _veto(_cancel(r), 0), err);
        _rejectAs(address(this), _expire(r), err);
        callbackRan = true;
    }

    // N-01: Reject empty and garbage approvals, PoPs and cancellations. Rejection leaves state unchanged.
    function test_N01_EmptyOrGarbage() public {
        _badProofs(address(0xcafe), "");
        _badProofs(address(0xCAFE), new bytes(2420));
    }

    // N-02: Reject guardian, EntryPoint and self without proof. Rejection leaves state unchanged.
    function test_N02_SenderOnly() public {
        // PQ guardians normally have no EOA. Even a populated legacy address must grant no authority.
        address operator = makeAddr("guardian operator");
        _store(g + 2, bytes32(uint256(_load(g + 2)) | (uint256(uint160(operator)) << 24)));
        assertEq(account.guardianState(0).ecdsaAddress, operator);
        _badProofs(operator, "");
        _badProofs(EP, "");
        _badProofs(address(account), "");
    }

    // N-03: Reject a valid signature for another digest. Rejection leaves state unchanged.
    function test_N03_OtherDigest() public {
        _other(keccak256("different digest"));
    }

    // N-04: Reject a foreign chain signature. Rejection leaves state unchanged.
    function test_N04_CrossChain() public {
        _other(keccak256(abi.encode(DOMAIN, block.chainid + 1, address(account), EP, _r())));
    }

    // N-05: Reject a foreign account signature. Rejection leaves state unchanged.
    function test_N05_CrossAccount() public {
        _other(keccak256(abi.encode(DOMAIN, block.chainid, address(0xBEEF), EP, _r())));
    }

    // N-06: Reject a foreign EntryPoint signature. Rejection leaves state unchanged.
    function test_N06_CrossEntryPoint() public {
        _other(keccak256(abi.encode(DOMAIN, block.chainid, address(account), address(0xBEEF), _r())));
    }

    // N-07: Reject each of 17 mutated words with the original signature. Rejection leaves state unchanged.
    function test_N07_AllWords() public {
        for (uint256 i; i < 17; ++i) {
            _mutate(i, 0);
        }
    }

    // N-08: Reject bad version, mode, target or algorithm. Rejection leaves state unchanged.
    function test_N08_Structure() public {
        R.RecoveryRequest memory r = _r();
        r.version = 2;
        _reject(_vote(r, 0), R.InvalidRecoveryVersion.selector);
        _reject(_finish(r), R.InvalidRecoveryVersion.selector);
        r.version = 1;
        uint8 current = r.mode;
        for (uint8 mode = 0; mode <= 4; ++mode) {
            if (mode == current) continue;
            r.mode = mode;
            _reject(_vote(r, 0), R.RecoveryModeMismatch.selector);
            _reject(_finish(r), R.RecoveryModeMismatch.selector);
            R.RecoveryCancelRequest memory c = _cancel(r);
            c.mode = mode;
            _reject(_veto(c, 0), R.RecoveryModeMismatch.selector);
        }
        r.mode = current;
        for (uint8 slot = 0; slot <= 3; ++slot) {
            for (uint16 alg = 1; alg <= 0x101; alg += 0x100) {
                if ((slot == 1 && alg == 1 && current != PQ) || (slot == 2 && alg == 0x101 && current != LEGACY)) {
                    continue;
                }
                r.targetSlot = slot;
                r.newAlgorithm = alg;
                _reject(_vote(r, 0), R.RecoveryTargetMismatch.selector);
                _reject(_finish(r), R.RecoveryTargetMismatch.selector);
            }
        }
    }

    // N-09: Reject future, past, oversized or insufficient queue windows and retain vote one. Rejection leaves state unchanged.
    function test_N09_Window() public {
        R.RecoveryRequest memory r = _r();
        ++r.validAfter;
        _reject(_vote(r, 0), R.InvalidRecoveryWindow.selector);
        r.validAfter = 0;
        r.validUntil = uint48(block.timestamp - 1);
        _reject(_vote(r, 0), R.InvalidRecoveryWindow.selector);
        r.validUntil = 30 days + 1;
        _reject(_vote(r, 0), R.InvalidRecoveryWindow.selector);
        r.validUntil = uint48(block.timestamp + 3 days - 1);
        _send(_vote(r, 0));
        _reject(_vote(r, 1), R.InsufficientRecoveryWindow.selector);
        assertEq(_first(_digest(r), false), account.guardianState(0).pkHash);
        _idle(0);
        _reject(_vote(r, 0), R.DuplicateRecoveryApproval.selector);
    }

    // N-10: Reject out-of-range and unconfigured guardians. Rejection leaves state unchanged.
    function test_N10_GuardianIndex() public {
        R.RecoveryRequest memory r = _r();
        _reject(abi.encodeCall(R.approvePQRecovery, (r, 3, _proof(0, _digest(r)))), G.InvalidGuardianIndex.selector);
        _store(g + 2, 0);
        _reject(_vote(r, 0), R.PQGuardiansNotReady.selector);
    }

    // N-11: Reject a second vote by one identity. Rejection leaves state unchanged.
    function test_N11_Duplicate() public {
        R.RecoveryRequest memory r = _r();
        _send(_vote(r, 0));
        _reject(_vote(r, 0), R.DuplicateRecoveryApproval.selector);
    }

    // N-12: Reject the same public key at another index. Rejection leaves state unchanged.
    function test_N12_MovedIdentity() public {
        R.RecoveryRequest memory r = _r();
        _send(_vote(r, 0));
        bytes32 other = _load(g + 5);
        _store(g + 5, _load(g + 1));
        _reject(_vote(r, 1), R.PQGuardiansNotReady.selector);
        _store(g + 1, other);
        _reject(_vote(r, 1), R.DuplicateRecoveryApproval.selector);
    }

    // N-13: Reject ECDSA or other non-PQ guardians. Rejection leaves state unchanged.
    function test_N13_GuardianAlgorithm() public {
        for (uint256 i; i < 3; ++i) {
            uint256 slot = g + 2 + 4 * i;
            _store(slot, bytes32(uint256(0x10001)));
            _reject(_vote(_r(), 0), R.PQGuardiansNotReady.selector);
            _store(slot, bytes32(uint256(0x10202)));
            _reject(_vote(_r(), 0), R.PQGuardiansNotReady.selector);
            _store(slot, bytes32(uint256(0x10101)));
        }
    }

    // N-14: Reject empty, 2419 and 2421 byte signatures. Rejection leaves state unchanged.
    function test_N14_ProofLength() public {
        bytes memory proof = _proof(0, _digest(_r()));
        _badProofs(RELAY, bytes.concat(proof, hex"00"));
        assembly ("memory-safe") { mstore(proof, 2419) }
        _badProofs(RELAY, proof);
        _badProofs(RELAY, "");
    }

    // N-15: Invalidate votes and queue completion even after same-key reconfiguration. Rejection leaves state unchanged.
    function test_N15_Reconfigure() public {
        R.RecoveryRequest memory r = _r();
        _send(_vote(r, 0));
        _reconfigure(0, 0);
        _reject(_vote(r, 1), R.RecoverySnapshotMismatch.selector);
        r = _r();
        _queue(r);
        _reconfigure(1, 1);
        vm.warp(block.timestamp + 48 hours);
        _reject(_finish(r), R.RecoverySnapshotMismatch.selector);
        _cancelBoth(r);
    }

    // N-16: Reject a pre-rotation snapshot. Rejection leaves state unchanged.
    function test_N16_Rotation() public {
        R.RecoveryRequest memory r = _r();
        _queue(r);
        bytes memory key = _material(target, 12);
        bytes32 hash = keccak256(key);
        bytes32 pop = keccak256(
            abi.encode(
                keccak256("QuantumSafe.Rotate.v1.PoP"),
                block.chainid,
                address(account),
                hash,
                target == 1 ? bytes32(0) : r.activeKeyId,
                r.expectedPQKeyVersion,
                r.policyEpoch
            )
        );
        _execute(
            _op(
                M.ROTATE,
                abi.encode(
                    target, r.currentKeyHash, r.expectedPQKeyVersion, r.newAlgorithm, hash, key, _pop(target, 12, pop)
                )
            )
        );
        vm.warp(block.timestamp + 48 hours);
        _reject(_finish(r), R.RecoverySnapshotMismatch.selector);
        _reject(_vote(r, 2), R.RecoverySnapshotMismatch.selector);
    }

    // N-17: Reject a stale mode. Rejection leaves state unchanged.
    function test_N17_ModeChange() public {
        R.RecoveryRequest memory r = _r();
        _queue(r);
        vm.warp(block.timestamp + 48 hours);
        R.RecoveryCancelRequest memory c = _cancel(r);
        for (uint256 mode = 1; mode <= 3; ++mode) {
            if (mode == r.mode) continue;
            _store(k + 1, bytes32((uint256(8) << 8) | mode));
            _reject(_finish(r), R.RecoveryModeMismatch.selector);
            _reject(_vote(r, 2), R.RecoveryModeMismatch.selector);
            _reject(_veto(c, 0), R.RecoveryModeMismatch.selector);
        }
    }

    // N-18: Reject all entries for a consumed nonce. Rejection leaves state unchanged.
    function test_N18_Consumed() public {
        R.RecoveryRequest memory r = _r();
        _queue(r);
        _cancelBoth(r);
        _reject(_vote(r, 2), R.RecoverySnapshotMismatch.selector);
        _reject(_finish(r), R.RecoverySnapshotMismatch.selector);
        _reject(_veto(_cancel(r), 0), R.RecoverySnapshotMismatch.selector);
        _reject(_expire(r), R.RecoveryNotQueued.selector);
    }

    // N-19: Reject wrong current key hash or version. Rejection leaves state unchanged.
    function test_N19_KeySnapshot() public {
        R.RecoveryRequest memory r = _r();
        r.currentKeyHash = bytes32(uint256(87));
        _reject(_vote(r, 0), R.RecoverySnapshotMismatch.selector);
        r = _r();
        ++r.expectedPQKeyVersion;
        _reject(_vote(r, 0), R.RecoverySnapshotMismatch.selector);
    }

    // N-20: Reject further and competing votes after queueing. Rejection leaves state unchanged.
    function test_N20_Competing() public {
        R.RecoveryRequest memory other = _request(keccak256(_key(42)));
        _send(_vote(other, 0));
        _queue(_r());
        _reject(_vote(other, 1), R.RecoveryAlreadyQueued.selector);
        _reject(_vote(_r(), 2), R.RecoveryAlreadyQueued.selector);
        _reject(_finish(other), R.RecoveryDigestMismatch.selector);
        _reject(_expire(other), R.RecoveryDigestMismatch.selector);
    }

    // N-21: Reject completion, cancellation and expiry when idle. Rejection leaves state unchanged.
    function test_N21_NoQueue() public {
        R.RecoveryRequest memory r = _r();
        _reject(_finish(r), R.RecoveryNotQueued.selector);
        _reject(_veto(_cancel(r), 1), R.RecoveryNotQueued.selector);
        _reject(_expire(r), R.RecoveryNotQueued.selector);
    }

    // N-22: Reject one second early and allow exactly at executeAfter. Rejection leaves state unchanged.
    function test_N22_Delay() public {
        R.RecoveryRequest memory r = _r();
        _queue(r);
        vm.warp(r.validAfter + 48 hours - 1);
        _reject(_finish(r), R.RecoveryTooEarly.selector);
        vm.warp(r.validAfter + 48 hours);
        _send(_finish(r));
        _idle(1);
    }

    // N-23: Prevent relayers from choosing executeAfter. Rejection leaves state unchanged.
    function test_N23_RelayTiming() public {
        R.RecoveryRequest memory r = _r();
        r.validAfter = 0;
        _send(_vote(r, 2));
        vm.warp(2 days);
        _reject(bytes.concat(_vote(r, 0), abi.encode(uint48(1))), ABI.NonCanonicalABI.selector);
        _send(_vote(r, 0));
        (,, uint48 when,) = account.recoveryState();
        assertEq(when, 4 days);
    }

    // N-24: Allow completion through validUntil and only expiry thereafter. Rejection leaves state unchanged.
    function test_N24_Deadline() public {
        R.RecoveryRequest memory r = _r();
        _queue(r);
        uint256 checkpoint = vm.snapshotState();
        vm.warp(r.validUntil);
        _send(_finish(r));
        _idle(1);
        assertTrue(vm.revertToStateAndDelete(checkpoint));
        vm.warp(r.validUntil + 1);
        _reject(_finish(r), R.InvalidRecoveryWindow.selector);
        _send(_expire(r));
        _idle(1);
    }

    // N-25: Reject expiry before and at validUntil. Rejection leaves state unchanged.
    function test_N25_EarlyExpiry() public {
        R.RecoveryRequest memory r = _r();
        _queue(r);
        _reject(_expire(r), R.RecoveryNotExpired.selector);
        vm.warp(r.validUntil);
        _reject(_expire(r), R.RecoveryNotExpired.selector);
    }

    // N-26: Reject mismatched material hash and length. Rejection leaves state unchanged.
    function test_N26_Material() public {
        R.RecoveryRequest memory r = _r();
        _queue(r);
        vm.warp(r.validAfter + 48 hours);
        bytes memory proof = _pop(target, 11, _digest(r));
        uint256 size = target == 1 ? 20 : 1312;
        _reject(
            abi.encodeCall(R.finalizePQRecovery, (r, _material(target, 12), proof)), R.InvalidRecoveryMaterial.selector
        );
        _reject(
            abi.encodeCall(R.finalizePQRecovery, (r, _material(3 - target, 11), proof)),
            R.InvalidRecoveryMaterial.selector
        );
        _reject(
            abi.encodeCall(R.finalizePQRecovery, (r, new bytes(size - 1), proof)), R.InvalidRecoveryMaterial.selector
        );
        _reject(
            abi.encodeCall(R.finalizePQRecovery, (r, new bytes(size + 1), proof)), R.InvalidRecoveryMaterial.selector
        );
    }

    function _badPop(R.RecoveryRequest memory r, bytes memory pop) private {
        _reject(abi.encodeCall(R.finalizePQRecovery, (r, _material(target, 11), pop)), R.InvalidRecoveryPoP.selector);
    }

    // N-27: Preserve valid material and isolate each wrong key, domain and proof.
    function test_N27_Possession() public {
        R.RecoveryRequest memory r = _r();
        _queue(r);
        vm.warp(r.validAfter + 48 hours);
        bytes32 d = _digest(r);
        _badPop(r, new bytes(target == 1 ? 65 : 2420));
        _badPop(r, _pop(target, 10, d));
        _badPop(r, _pop(target, 12, d));
        _badPop(r, _pop(target, 11, 0));
        _badPop(r, _proof(0, d));
        _badPop(r, _proof(1, _cd(_cancel(r))));
        for (uint256 i; i < 4; ++i) {
            bytes memory preimage = abi.encode(DOMAIN, block.chainid, address(account), EP, r);
            _flip(preimage, i, 0, false);
            _badPop(r, _pop(target, 11, keccak256(preimage)));
        }
        if (target == 1) {
            (uint8 v, bytes32 x, bytes32 y) = vm.sign(11, d);
            _badPop(r, abi.encodePacked(x, y, v - 27));
            uint256 order = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
            _badPop(r, abi.encodePacked(x, order - uint256(y), uint8(55 - v)));
            _badPop(r, abi.encodePacked(x, y));
            _badPop(r, abi.encodePacked(x, y, v, hex"00"));
        }
    }

    // N-29: Reject zero, current and guardian key at approval and completion. Rejection leaves state unchanged.
    function test_N29_NewKey() public {
        R.RecoveryRequest memory r = _r();
        _queue(r);
        vm.warp(r.validAfter + 48 hours);
        bytes32 other = target == 1 ? _load(k + 3) : keccak256(abi.encodePacked(account.registryState().ecdsaSigner));
        for (uint256 i; i < 7; ++i) {
            if ((i == 5 && r.mode == PQ) || (i == 6 && target == 2)) continue;
            bytes32 bad = i == 0
                ? bytes32(0)
                : i == 1
                    ? r.currentKeyHash
                    : i == 5 ? other : i == 6 ? keccak256(new bytes(20)) : _load(g + 1 + 4 * (i - 2));
            R.RecoveryRequest memory changed = abi.decode(abi.encode(r), (R.RecoveryRequest));
            changed.newKeyHash = bad;
            bytes4 err =
                i < 2 || i > 4 ? QSAccount.InvalidReplacementKey.selector : QSAccount.DuplicateGuardianKey.selector;
            _reject(_vote(changed, 0), err);
            _reject(_finish(changed), err);
        }
    }

    // N-30: Reject a guardian collision introduced after queueing. Rejection leaves state unchanged.
    function test_N30_LateCollision() public {
        R.RecoveryRequest memory r = _r();
        _queue(r);
        vm.warp(r.validAfter + 48 hours);
        uint256 cp = vm.snapshotState();
        _reconfigure(2, 11);
        _reject(_finish(r), R.RecoverySnapshotMismatch.selector);
        assertTrue(vm.revertToStateAndDelete(cp));
        _store(g + 9, r.newKeyHash);
        _reject(_finish(r), QSAccount.DuplicateGuardianKey.selector);
    }

    // N-31: Block nested approval, completion, cancellation and expiry. Rejection leaves state unchanged.
    function test_N31_Reentry() public {
        R.RecoveryRequest memory r = _r();
        _queue(r);
        vm.warp(r.validAfter + 48 hours);
        bytes32 beforeHash = _snapshot(_digest(r), _cd(_cancel(r)));
        _execute(_op(0, abi.encode(address(this), 0, abi.encodeCall(this.callback, (r)))));
        assertEq(_snapshot(_digest(r), _cd(_cancel(r))), beforeHash);
        assertTrue(callbackRan);
    }

    // N-32: Reject duplicate, mutated, expired and consumed cancellation votes and require two keys. Rejection leaves state unchanged.
    function test_N32_Cancellation() public {
        R.RecoveryRequest memory r = _r();
        _queue(r);
        R.RecoveryCancelRequest memory c = _cancel(r);
        _send(_veto(c, 0));
        (, bytes32 d,,) = account.recoveryState();
        assertEq(d, _digest(r));
        _reject(_veto(c, 0), R.DuplicateRecoveryApproval.selector);
        uint256 cp = vm.snapshotState();
        _store(g + 1, _load(g + 5));
        _store(g + 5, keccak256(_key(0)));
        _reject(_veto(c, 1), R.DuplicateRecoveryApproval.selector);
        assertTrue(vm.revertToStateAndDelete(cp));
        for (uint256 i; i < 13; ++i) {
            _mutateCancel(c, i, 0);
            _mutateCancel(c, i, 255);
        }
        R.RecoveryCancelRequest memory other = _cancel(r);
        other.validUntil -= 1 days;
        _send(_veto(other, 1));
        _reject(_veto(other, 1), R.DuplicateRecoveryApproval.selector);
        other.validAfter += 1 hours;
        _reject(_veto(other, 2), R.InvalidRecoveryWindow.selector);
        vm.warp(other.validUntil + 1);
        _reject(_veto(other, 2), R.InvalidRecoveryWindow.selector);
        _send(_veto(c, 2));
        _idle(1);
        _reject(_veto(c, 1), R.RecoverySnapshotMismatch.selector);
    }

    // N-33: Retain queue on wrong envelope, stale epoch or mismatched payload. Rejection leaves state unchanged.
    function test_N33_PolicyCancel() public {
        R.RecoveryRequest memory r = _r();
        _queue(r);
        PackedUserOperation memory op = _op(5, abi.encode(_digest(r), 0));
        op.signature =
            abi.encode(Sig.Envelope(1, 1, 0, r.policyEpoch + 1, 0, 0, abi.encodePacked(new bytes(64), uint8(27)), ""));
        _rejectAs(
            EP,
            abi.encodeCall(account.validateUserOp, (op, keccak256(op.callData), 0)),
            QSAccount.PolicySnapshotMismatch.selector
        );
        op = _op(5, abi.encode(_digest(r), 0));
        op.callData = Ops.route(5, r.mode, r.activeKeyId, r.policyEpoch - 1, abi.encode(_digest(r), 0));
        _rejectAs(
            EP,
            abi.encodeCall(account.validateUserOp, (op, keccak256(op.callData), 0)),
            QSAccount.PolicySnapshotMismatch.selector
        );
        _rejectAs(
            EP,
            abi.encodeCall(account.executeUserOp, (op, keccak256(op.callData))),
            QSAccount.PolicySnapshotMismatch.selector
        );
        for (uint256 i; i < 2; ++i) {
            op = _op(5, abi.encode(i == 0 ? bytes32(uint256(123)) : _digest(r), i));
            _checkValidation(op);
            _rejectAs(
                EP,
                abi.encodeCall(account.executeUserOp, (op, keccak256(op.callData))),
                R.RecoveryDigestMismatch.selector
            );
        }
    }

    // N-34: Consume once in every ordering of terminal actions. Rejection leaves state unchanged.
    function test_N34_Exclusion() public {
        R.RecoveryRequest memory r = _r();
        _queue(r);
        R.RecoveryCancelRequest memory c = _cancel(r);
        _send(_veto(c, 0));
        bytes[3] memory actions = [_finish(r), _veto(c, 2), _expire(r)];
        for (uint256 i; i < 3; ++i) {
            for (uint256 j = 1; j <= 2; ++j) {
                uint256 cp = vm.snapshotState();
                vm.warp(i == 2 ? r.validUntil + 1 : r.validUntil);
                _send(actions[i]);
                _idle(1);
                for (uint256 order; order < 2; ++order) {
                    uint256 next = (i + (order == 0 ? j : 3 - j)) % 3;
                    _reject(
                        actions[next],
                        next == 2
                            ? R.RecoveryNotQueued.selector
                            : i == 2 ? R.InvalidRecoveryWindow.selector : R.RecoverySnapshotMismatch.selector
                    );
                }
                _idle(1);
                assertTrue(vm.revertToStateAndDelete(cp));
            }
        }
    }

    // N-35: Reject malformed calldata and checked epoch, version and nonce overflow. Rejection leaves state unchanged.
    function test_N35_MalformedAndOverflow() public {
        R.RecoveryRequest memory r = _r();
        _reject(hex"010203", 0);
        _reject(abi.encodePacked(R.approvePQRecovery.selector), 0);
        _reject(abi.encodePacked(R.finalizePQRecovery.selector), 0);
        _reject(abi.encodePacked(R.approveRecoveryCancellation.selector), 0);
        _reject(abi.encodePacked(R.expireRecovery.selector), 0);
        _reject(bytes.concat(_vote(r, 0), hex"ff"), ABI.NonCanonicalABI.selector);
        _reject(bytes.concat(_finish(r), hex"ff"), ABI.NonCanonicalABI.selector);
        _reject(bytes.concat(_veto(_cancel(r), 0), hex"ff"), ABI.NonCanonicalABI.selector);
        _reject(bytes.concat(_expire(r), hex"ff"), ABI.NonCanonicalABI.selector);
        for (uint256 i; i < 3; ++i) {
            if (i == 1 && target == 1) continue;
            uint256 cp = vm.snapshotState();
            uint256 max = type(uint64).max;
            if (i == 0) _store(k + 1, bytes32((max << 8) | r.mode));
            if (i == 1) _store(k + 4, bytes32((uint256(1) << 72) | max));
            if (i == 2) _store(base, bytes32(max));
            r = _r();
            if (i == 2) {
                _reject(_vote(r, 0), R.RecoverySnapshotMismatch.selector);
                // This queue is unreachable via approvals. Exercise the checked consume backstop.
                _store(base, bytes32(max | (uint256(r.validAfter + 48 hours) << 64) | (uint256(r.validUntil) << 112)));
                _store(base + 1, _digest(r));
            } else {
                _queue(r);
            }
            vm.warp(r.validAfter + 48 hours);
            _reject(_finish(r), 0x4e487b71);
            if (i == 2) {
                _send(_veto(_cancel(r), 0));
                _reject(_veto(_cancel(r), 1), 0x4e487b71);
                vm.warp(r.validUntil + 1);
                _reject(_expire(r), 0x4e487b71);
            }
            assertTrue(vm.revertToStateAndDelete(cp));
        }
    }

    function testFinalizePreservesOtherSlot() public {
        _complete();
    }

    function _complete() internal {
        R.RecoveryRequest memory r = _r();
        Keys.State memory beforeState = account.registryState();
        bytes memory copy = account.publicKeyCopy();
        (bytes32 a, bytes32 t) = account.precomputedCodeHashes();
        _queue(r);
        vm.warp(r.validAfter + 48 hours);
        vm.expectEmit(true, true, true, true, address(account));
        emit R.RecoveryFinalized(_digest(r), r.recoveryNonce, target, r.newKeyHash, r.policyEpoch + 1);
        _send(_finish(r));
        _idle(r.recoveryNonce + 1);
        assertEq(_first(_digest(r), false), 0);
        Keys.State memory afterState = account.registryState();
        ++beforeState.policyEpoch;
        if (target == 1) {
            beforeState.ecdsaSigner = vm.addr(11);
        } else {
            ++beforeState.keyVersion;
            beforeState.publicKeyHash = r.newKeyHash;
            a = r.newKeyHash;
            t = keccak256(abi.encode(a));
            if (account.storageMode() == StorageMode.A) copy = _key(11);
        }
        assertEq(abi.encode(afterState), abi.encode(beforeState));
        assertEq(account.publicKeyCopy(), copy);
        (bytes32 actualA, bytes32 actualT) = account.precomputedCodeHashes();
        assertEq(actualA, a);
        assertEq(actualT, t);
    }

    function testMaxMinusOneCompletesAndMaxRejects() public {
        _store(base, bytes32(uint256(type(uint64).max - 1)));
        _complete();
        R.RecoveryRequest memory next = _request(keccak256(_material(target, 12)));
        _reject(_vote(next, 0), R.RecoverySnapshotMismatch.selector);
        assertEq(_first(_digest(next), false), 0);
        _idle(type(uint64).max);
    }

    function testNeighbors() public {
        R.RecoveryRequest memory r = _r();
        _queue(r);
        for (uint256 i; i < 2; ++i) {
            uint256 cp = vm.snapshotState();
            vm.warp(i == 0 ? r.validAfter + 48 hours + 1 : r.validUntil - 1);
            _reject(_expire(r), R.RecoveryNotExpired.selector);
            _send(_finish(r));
            _idle(1);
            assertTrue(vm.revertToStateAndDelete(cp));
        }
    }

    function testQueueAndClockPrecedeProofChecks() public {
        R.RecoveryRequest memory r = _r();
        bytes memory bad = abi.encodeCall(R.finalizePQRecovery, (r, _material(target, 11), bytes("")));
        R.RecoveryCancelRequest memory c = _cancel(r);
        bytes memory veto = abi.encodeCall(R.approveRecoveryCancellation, (c, 0, bytes("")));
        _reject(bad, R.RecoveryNotQueued.selector);
        _reject(veto, R.RecoveryNotQueued.selector);
        _queue(r);
        _reject(bad, R.RecoveryTooEarly.selector);
        _reject(veto, R.InvalidGuardianApproval.selector);
        c.queuedRecoveryDigest = bytes32(uint256(77));
        _reject(abi.encodeCall(R.approveRecoveryCancellation, (c, 0, bytes(""))), R.RecoveryDigestMismatch.selector);
        R.RecoveryRequest memory other = _request(keccak256(_material(target, 12)));
        _reject(abi.encodeCall(R.finalizePQRecovery, (other, "", "")), R.RecoveryDigestMismatch.selector);
        vm.warp(r.validAfter + 48 hours);
        _reject(bad, R.InvalidRecoveryPoP.selector);
        vm.warp(r.validUntil + 1);
        _reject(bad, R.InvalidRecoveryWindow.selector);
        _reject(veto, R.InvalidRecoveryWindow.selector);
    }

    function testPriorValidPoPOnFreshQueue() public {
        R.RecoveryRequest memory r = _r();
        bytes memory old = _pop(target, 11, _digest(r));
        _queue(r);
        vm.warp(r.validAfter + 48 hours);
        // Demonstrate validity, then cancel instead and queue the same replacement at a fresh nonce.
        uint256 cp = vm.snapshotState();
        _send(abi.encodeCall(R.finalizePQRecovery, (r, _material(target, 11), old)));
        assertTrue(vm.revertToStateAndDelete(cp));
        _cancelBoth(r);
        ++r.recoveryNonce;
        _queue(r);
        vm.warp(block.timestamp + 48 hours);
        _badPop(r, old);
        _send(_finish(r));
        _idle(2);

        R.RecoveryRequest memory next = _request(keccak256(_material(target, 12)));
        _queue(next);
        vm.warp(next.validAfter + 48 hours);
        _reject(
            abi.encodeCall(R.finalizePQRecovery, (next, _material(target, 12), _pop(target, 11, _digest(r)))),
            R.InvalidRecoveryPoP.selector
        );
        _send(_finishWith(next, 12));
        _idle(3);
    }

    function testGuardianCannotUseECDSAOrMainKey() public {
        R.RecoveryRequest memory r = _r();
        _reject(abi.encodeCall(R.approvePQRecovery, (r, 0, _ecdsa(12, _digest(r)))), R.InvalidGuardianApproval.selector);
        bytes32 first = _load(g + 1);
        _store(g + 1, _load(k + 3));
        _reject(_vote(r, 0), R.PQGuardiansNotReady.selector);
        if (r.mode != PQ) {
            _store(g + 1, keccak256(abi.encodePacked(vm.addr(OWNER_KEY))));
            _reject(_vote(r, 0), R.PQGuardiansNotReady.selector);
        }
        _store(g + 1, first);
        _queue(r);
        R.RecoveryCancelRequest memory c = _cancel(r);
        _reject(
            abi.encodeCall(R.approveRecoveryCancellation, (c, 0, _ecdsa(12, _cd(c)))),
            R.InvalidGuardianApproval.selector
        );
        _store(g + 2, bytes32(uint256(0x10001)));
        _reject(_veto(c, 0), R.PQGuardiansNotReady.selector);
        _reject(_finish(r), R.PQGuardiansNotReady.selector);
    }

    function _hybridRequiresBothLegs() internal {
        R.RecoveryRequest memory r = _r();
        _queue(r);
        for (uint256 i; i < 2; ++i) {
            PackedUserOperation memory op = _op(5, abi.encode(_digest(r), 0));
            Sig.Envelope memory env = abi.decode(op.signature, (Sig.Envelope));
            if (i == 0) env.ecdsaSignature = "";
            else env.mldsaSignature = "";
            op.signature = abi.encode(env);
            _rejectAs(
                EP,
                abi.encodeCall(account.validateUserOp, (op, keccak256(op.callData), 0)),
                Sig.InvalidEnvelope.selector
            );
            // A correctly sized but invalid leg fails validation without authorizing execution.
            if (i == 0) env.ecdsaSignature = _ecdsa(12, 0);
            else env.mldsaSignature = new bytes(2420);
            op.signature = abi.encode(env);
            bytes32 beforeHash = _snapshot(_digest(r), 0);
            vm.recordLogs();
            vm.prank(EP);
            assertEq(account.validateUserOp(op, keccak256(op.callData), 0), 1);
            assertEq(vm.getRecordedLogs().length, 0);
            assertEq(_snapshot(_digest(r), 0), beforeHash);
        }
    }
}

contract Phase9RecoveryTest is RecoveryCases {
    function setUp() public {
        _mockSetup();
    }
}

contract Phase9RecoveryLegacyTest is RecoveryCases {
    function setUp() public {
        _mockMode(LEGACY, 1, StorageMode.A);
    }

    function testNoRegisteredCandidate() public {
        for (uint256 i = 2; i < 48; ++i) {
            _store(k + i, 0);
        }
        R.RecoveryRequest memory r = _r();
        assertEq(r.activeKeyId, 0);
        assertEq(r.expectedPQKeyVersion, 0);
        _complete();
    }
}

contract Phase9RecoveryHybridECDSATest is RecoveryCases {
    function setUp() public {
        _mockMode(HYBRID, 1, StorageMode.A);
    }

    function testSequentialHybrid() public {
        _complete();
        target = 2;
        _complete();
        assertEq(account.registryState().policyEpoch, 10);
        _idle(2);
    }

    function testPolicyCancelMissingLeg() public {
        _hybridRequiresBothLegs();
    }
}

contract Phase9RecoveryHybridPQTest is RecoveryCases {
    function setUp() public {
        _mockMode(HYBRID, 2, StorageMode.A);
    }

    function testStorageB() public {
        _mockMode(HYBRID, 2, StorageMode.B);
        _complete();
    }

    function testPolicyCancelMissingLeg() public {
        _hybridRequiresBothLegs();
    }
}
