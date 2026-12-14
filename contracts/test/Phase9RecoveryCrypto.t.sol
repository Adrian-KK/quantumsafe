// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {RecoveryFixture} from "./helpers/RecoveryFixture.sol";
import {MLDSAKeyFactory} from "mldsa-solidity/MLDSAKeyFactory.sol";
import {MLDSAPreparation as Prep} from "./helpers/MLDSAPreparation.sol";
import {MLDSAValidator} from "../src/validators/MLDSAValidator.sol";
import {IRecoveryManager as R} from "../src/recovery/IRecoveryManager.sol";
import {StorageMode} from "../src/registry/AccountPolicy.sol";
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
