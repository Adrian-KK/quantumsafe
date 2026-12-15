// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {RecoveryFixture} from "./helpers/RecoveryFixture.sol";
import {MLDSAKeyFactory} from "mldsa-solidity/MLDSAKeyFactory.sol";
import {MLDSAPreparation as Prep} from "./helpers/MLDSAPreparation.sol";
import {MLDSAValidator} from "../src/validators/MLDSAValidator.sol";
import {IRecoveryManager as R} from "../src/recovery/IRecoveryManager.sol";
import {ManagementCodec as M} from "../src/codec/ManagementCodec.sol";
import {UserOperationLib} from "@account-abstraction/core/UserOperationLib.sol";
import {StorageMode, LEGACY, HYBRID, PQ} from "../src/registry/AccountPolicy.sol";
import {KeyRegistryStorage as Keys} from "../src/registry/KeyRegistryStorage.sol";
import {SignatureEnvelopeCodec as Sig} from "../src/codec/SignatureEnvelopeCodec.sol";
import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";

/// @dev Real ML-DSA-44 vectors generated independently by script/phase9_vectors.rs.
/// Only the first two guardian keys have A/T. Guardian three is offline throughout.
contract Phase9RecoveryCryptoTest is RecoveryFixture {
    MLDSAKeyFactory private factory;
    MLDSAValidator private validator;
    bytes private replacement;

    function _field(string memory path) private view returns (bytes memory) {
        return vm.parseJsonBytes(vm.readFile("./test/fixtures/phase9-recovery.json"), path);
    }

    function _prepare(bytes memory key) private {
        Prep.prepareA(factory, key);
        Prep.prepareT(factory, key);
    }

    function setUp() public {
        factory = new MLDSAKeyFactory();
        validator = new MLDSAValidator(address(factory));
        bytes memory main = _field(".keys[0]");
        bytes memory first = _field(".keys[1]");
        bytes memory second = _field(".keys[2]");
        replacement = _field(".keys[4]");
        _seed(
            validator,
            StorageMode.B,
            keccak256(main),
            [keccak256(first), keccak256(second), keccak256(_field(".keys[3]"))]
        );
        _prepare(first);
        _prepare(second);
        _prepare(main);
    }

    function _gas(string memory label) private {
        uint256 used = vm.lastCallGas().gasTotalUsed;
        emit log_named_uint(label, used);
    }

    function _realQueue() private returns (R.RecoveryRequest memory r) {
        r = _request(keccak256(replacement));
        bytes32 d = _digest(r);
        assertEq(d, bytes32(_field(".digest")));
        bytes memory first = _field(".approve0");
        bytes memory second = _field(".approve1");
        vm.expectEmit(true, true, true, true, address(account));
        emit R.RecoveryApproved(d, 0, account.guardianState(0).pkHash);
        vm.prank(address(101));
        account.approvePQRecovery(r, 0, first);
        _gas("approve.first");
        _idle(0);
        _reject(abi.encodeCall(R.approvePQRecovery, (r, 1, first)), R.InvalidGuardianApproval.selector);
        vm.expectEmit(true, true, true, true, address(account));
        emit R.RecoveryApproved(d, 0, account.guardianState(1).pkHash);
        vm.expectEmit(true, true, false, true, address(account));
        emit R.RecoveryQueued(d, 0, r.validAfter + 48 hours, r.validUntil);
        vm.prank(address(102));
        account.approvePQRecovery(r, 1, second);
        _gas("approve.queue");
        (, bytes32 queued,,) = account.recoveryState();
        assertEq(queued, d);
    }

    // N-28: missing A or T rejects without state or events. The identical request succeeds once both exist.
    function test_N28_Precomputation() public {
        R.RecoveryRequest memory r = _realQueue();
        bytes memory pop = _field(".pop");
        bytes memory callData = abi.encodeCall(R.finalizePQRecovery, (r, replacement, pop));
        _reject(callData, R.RecoveryTooEarly.selector);
        vm.warp(r.validAfter + 48 hours);
        _reject(callData, MLDSAValidator.InvalidPrecomputedData.selector);
        Prep.prepareA(factory, replacement);
        _reject(callData, MLDSAValidator.InvalidPrecomputedData.selector);
        Prep.prepareT(factory, replacement);
        _reject(
            abi.encodeCall(R.finalizePQRecovery, (r, replacement, _field(".oldPop"))), R.InvalidRecoveryPoP.selector
        );
        _reject(abi.encodeCall(R.finalizePQRecovery, (r, "", pop)), R.InvalidRecoveryMaterial.selector);
        vm.expectEmit(true, true, true, true, address(account));
        emit R.RecoveryFinalized(_digest(r), 0, 2, r.newKeyHash, 9);
        vm.prank(address(103));
        account.finalizePQRecovery(r, replacement, pop);
        _gas("finalize");
        _idle(1);
        assertEq(_first(_digest(r), false), 0);
        Keys.State memory s = account.registryState();
        assertEq(s.publicKeyHash, r.newKeyHash);
        assertEq(s.ecdsaSigner, address(0));
        assertEq(s.keyId, r.activeKeyId);
        assertEq(s.mode, 3);
        assertEq(s.policyEpoch, r.policyEpoch + 1);
        assertEq(s.keyVersion, r.expectedPQKeyVersion + 1);
        assertEq(account.publicKeyCopy().length, 0);
        (,, bytes32 a, bytes32 t) = validator.inspectPrecomputed(r.newKeyHash);
        (bytes32 actualA, bytes32 actualT) = account.precomputedCodeHashes();
        assertEq(a, actualA);
        assertEq(t, actualT);
        _postRecoverySignature(".oldSignature", 1);
        _postRecoverySignature(".newSignature", 0);
    }

    function _postRecoverySignature(string memory label, uint256 expected) private {
        PackedUserOperation memory op = _op(0, abi.encode(address(42), 0, bytes("")));
        Sig.Envelope memory env = abi.decode(op.signature, (Sig.Envelope));
        env.mldsaSignature = _field(label);
        op.signature = abi.encode(env);
        bytes32 beforeHash = _snapshot(0, 0);
        vm.recordLogs();
        vm.prank(EP);
        assertEq(account.validateUserOp(op, keccak256("post-recovery op"), 0), expected);
        assertEq(_snapshot(0, 0), beforeHash);
        assertEq(vm.getRecordedLogs().length, 0);
    }

    function testGuardianCancelWithoutMainKey() public {
        R.RecoveryRequest memory r = _realQueue();
        R.RecoveryCancelRequest memory c = _cancel(r);
        assertEq(_cd(c), bytes32(_field(".cancelDigest")));
        bytes memory first = _field(".cancel0");
        bytes memory second = _field(".cancel1");
        _reject(
            abi.encodeCall(R.approveRecoveryCancellation, (c, 0, _field(".approve0"))),
            R.InvalidGuardianApproval.selector
        );
        vm.prank(address(201));
        account.approveRecoveryCancellation(c, 0, first);
        _gas("cancel.first");
        vm.expectEmit(true, true, false, true, address(account));
        emit R.RecoveryCancelled(_digest(r), 0);
        vm.prank(address(202));
        account.approveRecoveryCancellation(c, 1, second);
        _gas("cancel.consume");
        _idle(1);
        assertEq(account.registryState().publicKeyHash, r.currentKeyHash);
    }

    function testPermissionlessExpiry() public {
        R.RecoveryRequest memory r = _realQueue();
        vm.warp(r.validUntil + 1);
        vm.prank(address(303));
        account.expireRecovery(r);
        _gas("expire");
        _idle(1);
    }
}

/// @dev Separate CREATE fixtures keep the original Phase 9 vectors byte-identical.
contract Phase9RecoveryExtendedCryptoTest is RecoveryFixture {
    MLDSAKeyFactory private factory;
    MLDSAValidator private validator;

    function setUp() public {
        factory = new MLDSAKeyFactory();
        validator = new MLDSAValidator(address(factory));
    }

    function _prepare(bytes memory key) private returns (bytes32) {
        Prep.prepareA(factory, key);
        Prep.prepareT(factory, key);
        return keccak256(key);
    }

    function _field(string memory path) private view returns (bytes memory) {
        return vm.parseJsonBytes(vm.readFile("./test/fixtures/phase9s-crypto.json"), path);
    }

    function _setup(uint8 mode, uint8 slot, StorageMode storageMode) private {
        bytes32 first = _prepare(_field(".keys[1]"));
        bytes32 second = _prepare(_field(".keys[2]"));
        _seed(validator, storageMode, keccak256(_field(".keys[0]")), [first, second, keccak256(_field(".keys[3]"))]);
        target = slot;
        _store(k + 1, bytes32((uint256(8) << 8) | mode));
        if (mode != PQ) _store(k, bytes32(uint256(uint160(vm.addr(OWNER_KEY)))));
    }

    function _approve(string memory label, R.RecoveryRequest memory r) private {
        assertEq(_digest(r), bytes32(_field(string.concat(label, ".digest"))));
        account.approvePQRecovery(r, 0, _field(string.concat(label, ".approve0")));
        account.approvePQRecovery(r, 1, _field(string.concat(label, ".approve1")));
        vm.warp(r.validAfter + 48 hours);
    }

    function _recover(uint8 mode, uint8 slot, StorageMode storageMode, string memory label) private {
        _setup(mode, slot, storageMode);
        bytes memory material = slot == 1 ? _material(1, 11) : _field(".keys[4]");
        if (slot == 2) _prepare(material);
        R.RecoveryRequest memory r = _request(keccak256(material));
        _approve(label, r);
        bytes memory proof = slot == 1 ? _ecdsa(11, _digest(r)) : _field(".hybridPQ.pop");
        account.finalizePQRecovery(r, material, proof);
        _idle(1);
        Keys.State memory s = account.registryState();
        assertEq(s.policyEpoch, 9);
        assertEq(s.mode, mode);
        assertEq(s.ecdsaSigner, vm.addr(slot == 1 ? 11 : OWNER_KEY));
        assertEq(s.publicKeyHash, slot == 1 ? keccak256(_field(".keys[0]")) : r.newKeyHash);
        if (slot == 2 && storageMode == StorageMode.A) assertEq(account.publicKeyCopy(), material);
    }

    function testRealLegacy() public {
        _recover(LEGACY, 1, StorageMode.B, ".legacy");
    }

    function testRealHybridECDSA() public {
        _recover(HYBRID, 1, StorageMode.B, ".hybridECDSA");
    }

    function testRealHybridPQA() public {
        _recover(HYBRID, 2, StorageMode.A, ".hybridPQ");
    }

    function testRealHybridPQB() public {
        _recover(HYBRID, 2, StorageMode.B, ".hybridPQ");
    }

    function _badApproval(R.RecoveryRequest memory r, bytes memory proof) private {
        _reject(abi.encodeCall(R.approvePQRecovery, (r, 0, proof)), R.InvalidGuardianApproval.selector);
    }

    function testMalformedRealApprovalsAndCheapRejections() public {
        _setup(HYBRID, 2, StorageMode.B);
        R.RecoveryRequest memory r = _request(keccak256(_field(".keys[4]")));
        bytes memory proof = _field(".hybridPQ.approve0");
        _badApproval(r, bytes.concat(proof, hex"00"));
        _badApproval(r, _field(".legacy.approve0"));
        proof[0] ^= 0x01;
        _badApproval(r, proof);
        proof[0] ^= 0x01;
        assembly ("memory-safe") { mstore(proof, 2419) }
        _badApproval(r, proof);
        account.approvePQRecovery(r, 0, _field(".hybridPQ.approve0"));
        bytes memory bad = _field(".legacy.approve0");
        _cheap(r, 0, bad, R.DuplicateRecoveryApproval.selector);
        uint256 cp = vm.snapshotState();
        vm.warp(r.validUntil - 3 days + 1);
        _cheap(r, 1, bad, R.InsufficientRecoveryWindow.selector);
        assertTrue(vm.revertToStateAndDelete(cp));
        account.approvePQRecovery(r, 1, _field(".hybridPQ.approve1"));
        _cheap(r, 2, bad, R.RecoveryAlreadyQueued.selector);
    }

    function _cheap(R.RecoveryRequest memory r, uint8 i, bytes memory bad, bytes4 reason) private {
        uint256 used = _rejectAs(RELAY, abi.encodeCall(R.approvePQRecovery, (r, i, bad)), reason);
        assertLt(used, 200000);
    }

    function testRealMalformedMaterialAndPoP() public {
        _setup(HYBRID, 2, StorageMode.B);
        bytes memory key = _field(".keys[4]");
        R.RecoveryRequest memory r = _request(_prepare(key));
        _approve(".hybridPQ", r);
        bytes memory pop = _field(".hybridPQ.pop");
        for (uint256 i = 1311; i <= 1313; i += 2) {
            _reject(abi.encodeCall(R.finalizePQRecovery, (r, new bytes(i), pop)), R.InvalidRecoveryMaterial.selector);
        }
        _reject(
            abi.encodeCall(R.finalizePQRecovery, (r, key, bytes.concat(pop, hex"00"))), R.InvalidRecoveryPoP.selector
        );
        pop[0] ^= 0x01;
        _reject(abi.encodeCall(R.finalizePQRecovery, (r, key, pop)), R.InvalidRecoveryPoP.selector);
        bytes memory shortened = _field(".hybridPQ.pop");
        assembly ("memory-safe") { mstore(shortened, 2419) }
        _reject(abi.encodeCall(R.finalizePQRecovery, (r, key, shortened)), R.InvalidRecoveryPoP.selector);
    }

    function testZeroMaterialNeedsPossessionEvenWithAT() public {
        _setup(PQ, 2, StorageMode.B);
        bytes memory key = new bytes(1312);
        R.RecoveryRequest memory r = _request(_prepare(key));
        _approve(".zero", r);
        _reject(abi.encodeCall(R.finalizePQRecovery, (r, key, _field(".hybridPQ.pop"))), R.InvalidRecoveryPoP.selector);
    }

    function entryPointHash(PackedUserOperation calldata op) external view returns (bytes32) {
        return keccak256(abi.encode(UserOperationLib.hash(op), EP, block.chainid));
    }

    function testDaemonPolicyCancellation() public {
        string memory json = vm.readFile("./test/fixtures/phase9s-userop.json");
        bytes32 main = _prepare(vm.parseJsonBytes(json, ".publicKey"));
        _seed(validator, StorageMode.B, main, [bytes32(uint256(1)), bytes32(uint256(2)), bytes32(uint256(3))]);
        bytes32 queued = bytes32(uint256(123));
        _store(base + 1, queued);
        PackedUserOperation memory op = _op(M.RECOVERY_CANCEL, abi.encode(queued, uint64(0)));
        assertEq(op.callData, vm.parseJsonBytes(json, ".callData"));
        Sig.Envelope memory env = abi.decode(op.signature, (Sig.Envelope));
        env.mldsaSignature = vm.parseJsonBytes(json, ".signature");
        op.signature = abi.encode(env);
        bytes32 h = this.entryPointHash(op);
        assertEq(
            Sig.signingDigest(M.domain(5), block.chainid, address(account), EP, h, env),
            vm.parseJsonBytes32(json, ".digest")
        );
        vm.startPrank(EP);
        assertEq(account.validateUserOp(op, h, 0), 0);
        account.executeUserOp(op, h);
        vm.stopPrank();
        _idle(1);
    }
}
