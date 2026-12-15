// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {StorageMode, LEGACY, HYBRID, PQ} from "../src/registry/AccountPolicy.sol";
import {KeyRegistryStorage as Keys} from "../src/registry/KeyRegistryStorage.sol";
import {RecoveryFixture} from "./helpers/RecoveryFixture.sol";
import {IRecoveryManager as R} from "../src/recovery/IRecoveryManager.sol";
import {QuantumSafeAccount as QSAccount} from "../src/account/QuantumSafeAccount.sol";
import {CanonicalABI as ABI} from "../src/codec/CanonicalABI.sol";
import {ManagementCodec as M} from "../src/codec/ManagementCodec.sol";
import {SignatureEnvelopeCodec as Sig} from "../src/codec/SignatureEnvelopeCodec.sol";
import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {LegacyUserOp as Ops} from "./helpers/LegacyUserOp.sol";

abstract contract UserOpChecks is RecoveryFixture {
    function _validate(PackedUserOperation memory op, uint256 expected) internal {
        bytes32 beforeHash = _snapshot(0, 0);
        vm.recordLogs();
        vm.prank(EP);
        assertEq(account.validateUserOp(op, keccak256(op.callData), 0), expected);
        assertEq(vm.getRecordedLogs().length, 0);
        assertEq(_snapshot(0, 0), beforeHash);
    }

    function _invalidOp(PackedUserOperation memory op, bytes4 reason) internal {
        _rejectAs(EP, abi.encodeCall(account.validateUserOp, (op, keccak256(op.callData), 0)), reason);
    }
}

contract Phase9SecurityTest is UserOpChecks {
    uint256 private executions;

    function noteExecution() external {
        assertEq(msg.sender, address(account));
        ++executions;
    }

    function _post(uint8 mode, uint8 slot, StorageMode storageMode) private {
        _mockMode(mode, slot, storageMode);
        R.RecoveryRequest memory r = _r();
        _queue(r);
        vm.warp(r.validAfter + 48 hours);
        _send(_finish(r));
        bytes memory payload = abi.encode(address(this), 0, abi.encodeCall(this.noteExecution, ()));
        PackedUserOperation memory op = _signedOp(M.EXECUTE, payload, slot == 1 ? 11 : OWNER_KEY);
        bytes memory valid = op.signature;
        Sig.Envelope memory env = abi.decode(valid, (Sig.Envelope));
        // Sign the current epoch with the displaced key to isolate key rejection.
        if (slot == 1) {
            op = _op(M.EXECUTE, payload);
        } else {
            bytes32 d = Sig.signingDigest(M.domain(0), block.chainid, address(account), EP, keccak256(op.callData), env);
            env.mldsaSignature = _sig(r.currentKeyHash, d);
            op.signature = abi.encode(env);
        }
        _validate(op, 1);
        if (mode == HYBRID) {
            for (uint256 i; i < 2; ++i) {
                env = abi.decode(valid, (Sig.Envelope));
                if (i == 0) env.ecdsaSignature = "";
                else env.mldsaSignature = "";
                op.signature = abi.encode(env);
                _invalidOp(op, Sig.InvalidEnvelope.selector);
            }
        }
        op.signature = valid;
        _execute(op);
        assertEq(executions, 1);
    }

    function testPostLegacy() public {
        _post(LEGACY, 1, StorageMode.A);
    }

    function testPostHybridSigner() public {
        _post(HYBRID, 1, StorageMode.A);
    }

    function testPostHybridPQ() public {
        _post(HYBRID, 2, StorageMode.B);
    }

    function testPostPQA() public {
        _post(PQ, 2, StorageMode.A);
    }

    function testPostPQB() public {
        _post(PQ, 2, StorageMode.B);
    }

    function testRetainedVotesCannotContinue() public {
        _mockSetup();
        R.RecoveryRequest memory loser = _request(keccak256(_key(12)));
        _send(_vote(loser, 0));
        R.RecoveryRequest memory r = _r();
        _queue(r);
        R.RecoveryCancelRequest memory c = _cancel(r);
        _send(_veto(c, 1));
        vm.warp(r.validAfter + 48 hours);
        _send(_finish(r));
        assertEq(_first(_digest(r), false), 0);
        assertEq(_first(_digest(loser), false), account.guardianState(0).pkHash);
        assertEq(_first(_cd(c), true), account.guardianState(1).pkHash);
        _reject(_vote(loser, 1), R.RecoverySnapshotMismatch.selector);
        _reject(_veto(c, 2), R.RecoverySnapshotMismatch.selector);
        _fresh(2);
    }

    function _fresh(uint64 expected) private {
        R.RecoveryRequest memory next = _request(keccak256(_material(target, 15)));
        _queue(next);
        vm.warp(next.validAfter + 48 hours);
        _send(_finishWith(next, 15));
        _idle(expected);
    }

    function testPolicyCancelReplayAgainstNextNonce() public {
        _mockSetup();
        R.RecoveryRequest memory old = _r();
        _queue(old);
        PackedUserOperation memory op = _op(M.RECOVERY_CANCEL, abi.encode(_digest(old), old.recoveryNonce));
        _execute(op);
        R.RecoveryRequest memory fresh = _r();
        _queue(fresh);
        assertEq(fresh.recoveryNonce, 1);
        // Validation intentionally reads no recovery storage. Execution checks both fields.
        _validate(op, 0);
        _rejectAs(
            EP, abi.encodeCall(account.executeUserOp, (op, keccak256(op.callData))), R.RecoveryDigestMismatch.selector
        );
        vm.warp(fresh.validAfter + 48 hours);
        _send(_finish(fresh));
        _idle(2);
    }

    function testSameGuardiansDifferentAccounts() public {
        // Legacy's zero active ID leaves the account address as the sole difference.
        _mockMode(LEGACY, 1, StorageMode.B);
        QSAccount a = account;
        R.RecoveryRequest memory r = _r();
        bytes memory first = _vote(r, 0);
        bytes memory second = _vote(r, 1);
        _queue(r);
        _mockMode(LEGACY, 1, StorageMode.B);
        assertTrue(a != account);
        for (uint8 i; i < 3; ++i) {
            assertEq(a.guardianState(i).pkHash, account.guardianState(i).pkHash);
        }
        assertEq(abi.encode(r), abi.encode(_r()));
        _reject(first, R.InvalidGuardianApproval.selector);
        _reject(second, R.InvalidGuardianApproval.selector);
        _queue(r);
    }

    function testUint48Deadline() public {
        _mockSetup();
        uint256 end = type(uint48).max;
        vm.warp(end - 7 days);
        R.RecoveryRequest memory r = _r();
        assertEq(r.validUntil, end);
        _send(_vote(r, 0));
        vm.warp(end - 3 days + 1);
        _reject(_vote(r, 1), R.InsufficientRecoveryWindow.selector);
        vm.warp(end - 3 days);
        _send(_vote(r, 1));
        (,, uint48 when,) = account.recoveryState();
        assertEq(when, end - 1 days);
        vm.warp(end);
        _reject(_expire(r), R.RecoveryNotExpired.selector);
        uint256 cp = vm.snapshotState();
        _send(_finish(r));
        assertTrue(vm.revertToStateAndDelete(cp));
        vm.warp(end + 1);
        _reject(_finish(r), R.InvalidRecoveryWindow.selector);
        _send(_expire(r));
        _idle(1);
    }

    function _ecdsaGuardian(uint8 mode) private {
        _mockMode(mode, 1, StorageMode.B);
        R.RecoveryRequest memory r = _r();
        _queue(r);
        bytes memory key = _material(1, 19);
        bytes32 hash = keccak256(key);
        bytes32 pop = keccak256(
            abi.encode(
                keccak256("QuantumSafe.GuardianConfig.v1.PoP"),
                block.chainid,
                address(account),
                hash,
                bytes32(0),
                r.guardianSetVersion,
                r.policyEpoch
            )
        );
        _execute(_op(M.GUARDIAN_CONFIG, abi.encode(r.guardianSetVersion, 0, M.ECDSA, hash, key, _ecdsa(19, pop))));
        vm.warp(r.validAfter + 48 hours);
        _reject(_finish(r), R.RecoverySnapshotMismatch.selector);
        _reject(_veto(_cancel(r), 1), R.PQGuardiansNotReady.selector);
        uint256 cp = vm.snapshotState();
        _execute(_op(M.RECOVERY_CANCEL, abi.encode(_digest(r), 0)));
        _idle(1);
        assertTrue(vm.revertToStateAndDelete(cp));
        vm.warp(r.validUntil + 1);
        _send(_expire(r));
        _idle(1);
    }

    function testECDSAGuardianLegacy() public {
        _ecdsaGuardian(LEGACY);
    }

    function testECDSAGuardianHybrid() public {
        _ecdsaGuardian(HYBRID);
    }

    function _purpose(uint8 mode) private {
        _mockMode(mode, 2, StorageMode.A);
        R.RecoveryRequest memory r = _r();
        R.RecoveryCancelRequest memory c = _cancel(r);
        bytes memory approval = _proof(0, _digest(r));
        _reject(abi.encodeCall(R.approvePQRecovery, (r, 0, _proof(0, _cd(c)))), R.InvalidGuardianApproval.selector);
        _queue(r);
        _reject(abi.encodeCall(R.approveRecoveryCancellation, (c, 0, approval)), R.InvalidGuardianApproval.selector);
        vm.warp(r.validAfter + 48 hours);
        _reject(abi.encodeCall(R.finalizePQRecovery, (r, _key(11), approval)), R.InvalidRecoveryPoP.selector);
        PackedUserOperation memory op = _op(M.RECOVERY_CANCEL, abi.encode(_digest(r), 0));
        Sig.Envelope memory env = abi.decode(op.signature, (Sig.Envelope));
        env.mldsaSignature = _sig(r.currentKeyHash, _digest(r));
        op.signature = abi.encode(env);
        _validate(op, 1);
        _send(_finish(r));
    }

    function testPurposePQ() public {
        _purpose(PQ);
    }

    function testPurposeHybrid() public {
        _purpose(HYBRID);
    }

    function _transition(uint8 mode) private {
        _mockMode(mode, mode == LEGACY ? 1 : 2, StorageMode.A);
        R.RecoveryRequest memory r = _r();
        _queue(r);
        Keys.State memory s = account.registryState();
        if (mode == PQ) {
            bytes32 hash = keccak256(_key(12));
            bytes32 pop = keccak256(
                abi.encode(
                    keccak256("QuantumSafe.Rotate.v1.PoP"),
                    block.chainid,
                    address(account),
                    hash,
                    s.keyId,
                    s.keyVersion,
                    s.policyEpoch
                )
            );
            _execute(
                _op(M.ROTATE, abi.encode(2, s.publicKeyHash, s.keyVersion, M.MLDSA_44, hash, _key(12), _sig(hash, pop)))
            );
        } else {
            bytes memory proof;
            if (mode == LEGACY) {
                proof = _sig(
                    s.publicKeyHash,
                    keccak256(
                        abi.encode(
                            keccak256("QuantumSafe.Migrate.v1.PoP"),
                            block.chainid,
                            address(account),
                            s.publicKeyHash,
                            s.keyId,
                            s.keyVersion,
                            s.policyEpoch
                        )
                    )
                );
            }
            _execute(
                _op(
                    M.MIGRATE,
                    abi.encode(mode, mode + 1, s.keyId, s.keyVersion, s.publicKeyHash, r.guardianSetVersion, proof)
                )
            );
        }
        vm.warp(r.validAfter + 48 hours);
        _reject(_finish(r), mode == PQ ? R.RecoverySnapshotMismatch.selector : R.RecoveryModeMismatch.selector);
        _execute(_op(M.RECOVERY_CANCEL, abi.encode(_digest(r), 0)));
        _fresh(2);
    }

    function testQueuedLegacyMigration() public {
        _transition(LEGACY);
    }

    function testQueuedHybridMigration() public {
        _transition(HYBRID);
    }

    function testQueuedRotation() public {
        _transition(PQ);
    }
}

contract Phase9CanonicalRecoveryTest is RecoveryFixture {
    function _dirtyStatic(bytes memory data) private {
        uint8[10] memory narrow = [uint8(0), 1, 3, 4, 5, 6, 8, 9, 11, 12];
        for (uint256 i; i < narrow.length; ++i) {
            uint256 at = 4 + uint256(narrow[i]) * 32;
            data[at] = 0x80;
            _reject(data, bytes4(0));
            data[at] = 0;
        }
        _reject(bytes.concat(data, bytes32(0)), ABI.NonCanonicalABI.selector);
    }

    function _dirtyDynamic(bytes memory data, bool finalize) private {
        _dirtyStatic(data);
        data[data.length - 1] = 0x01;
        _reject(data, ABI.NonCanonicalABI.selector);
        data[data.length - 1] = 0;
        // Insert an unused head word. Both tails remain readable by the dispatcher.
        bytes memory shifted = new bytes(data.length + 32);
        assembly ("memory-safe") {
            let src := add(data, 32)
            let dst := add(shifted, 32)
            mcopy(dst, src, 484)
            mcopy(add(dst, 516), add(src, 484), sub(mload(data), 484))
            mstore(add(dst, 452), add(mload(add(src, 452)), 32))
            if finalize {
                mstore(add(dst, 420), add(mload(add(src, 420)), 32))
            }
        }
        _reject(shifted, ABI.NonCanonicalABI.selector);
        if (finalize) {
            assembly ("memory-safe") {
                let head := add(data, 452)
                let material := mload(head)
                mstore(head, mload(add(head, 32)))
                mstore(add(head, 32), material)
            }
            _reject(data, ABI.NonCanonicalABI.selector);
        } else {
            data[420] = 0x01;
            _reject(data, bytes4(0));
        }
    }

    function testStrictRecoveryABI() public {
        _mockSetup();
        R.RecoveryRequest memory r = _r();
        _dirtyDynamic(_vote(r, 0), false);
        _queue(r);
        vm.warp(r.validAfter + 48 hours);
        _dirtyDynamic(_finish(r), true);
        vm.warp(r.validUntil + 1);
        _dirtyStatic(_expire(r));
        _send(_expire(r));
    }
}

contract Phase9ValidationFuzzTest is UserOpChecks {
    // Each iteration covers one valid control and a mutation of that signed operation.
    // The mock ML-DSA validator authenticates the first 32 signature bytes.
    function _mutate(uint8 mode, uint8 change, uint256 seed) private {
        _mockMode(mode, mode == LEGACY ? 1 : 2, StorageMode.B);
        bool cancel = seed & 1 == 1;
        bytes memory payload = cancel ? abi.encode(bytes32(seed), uint64(1)) : abi.encode(address(42), seed, bytes(""));
        PackedUserOperation memory op = _op(cancel ? M.RECOVERY_CANCEL : M.EXECUTE, payload);
        _validate(op, 0);
        Sig.Envelope memory env = abi.decode(op.signature, (Sig.Envelope));
        bytes1 bit = bytes1(0x01) << ((seed >> 1) % 8);
        uint256 pos = (seed >> 4) % 32;
        uint8 choice = change % 6;
        if (choice == 0) {
            env.version = 2;
            op.signature = abi.encode(env);
            _invalidOp(op, Sig.InvalidEnvelope.selector);
        } else if (choice == 1) {
            // The bit index is bounded to the 64-bit epoch width.
            // forge-lint: disable-next-line(unsafe-typecast)
            env.policyEpoch ^= uint64(1) << uint64(seed % 64);
            op.signature = abi.encode(env);
            _invalidOp(op, QSAccount.PolicySnapshotMismatch.selector);
        } else if (choice == 2) {
            // Mutate a canonical value and recompute the EntryPoint stand-in hash.
            uint256 offset = cancel ? (seed & 512 == 0 ? pos : 56 + pos % 8) : 32 + pos;
            op.callData[4 + 6 * 32 + offset] ^= bit;
            _validate(op, 1);
        } else if (choice == 3) {
            if (mode == LEGACY || (mode == HYBRID && seed & 2 == 0)) env.ecdsaSignature = "";
            else env.mldsaSignature = "";
            op.signature = abi.encode(env);
            _invalidOp(op, Sig.InvalidEnvelope.selector);
        } else {
            if (mode == LEGACY || (mode == HYBRID && choice == 4)) env.ecdsaSignature[pos] ^= bit;
            else env.mldsaSignature[pos] ^= bit;
            op.signature = abi.encode(env);
            _validate(op, 1);
        }
    }

    function testFuzz_LegacyValidation(uint8 change, uint256 seed) public {
        _mutate(LEGACY, change, seed);
    }

    function testFuzz_HybridValidation(uint8 change, uint256 seed) public {
        _mutate(HYBRID, change, seed);
    }

    function testFuzz_PQValidation(uint8 change, uint256 seed) public {
        _mutate(PQ, change, seed);
    }
}
