// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

// Spec §7.1 assumes the ECDSA key is still uncompromised at migration time.
import {Vm} from "forge-std/Vm.sol";
import {IEntryPoint} from "@account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {QuantumSafeAccount as QSAccount} from "../src/account/QuantumSafeAccount.sol";
import {ManagementCodec as Management} from "../src/codec/ManagementCodec.sol";
import {CanonicalABI as ABI} from "../src/codec/CanonicalABI.sol";
import {SignatureEnvelopeCodec as Signature} from "../src/codec/SignatureEnvelopeCodec.sol";
import {IRecoveryManager as Recovery} from "../src/recovery/IRecoveryManager.sol";
import {GuardianStorage as Guardians} from "../src/registry/GuardianStorage.sol";
import {KeyRegistryStorage as Registry} from "../src/registry/KeyRegistryStorage.sol";
import {MLDSAValidator} from "../src/validators/MLDSAValidator.sol";
import {MLDSAPreparation as Prep} from "./helpers/MLDSAPreparation.sol";
import {LegacyUserOp as Ops} from "./helpers/LegacyUserOp.sol";
import {Phase6Operations} from "./helpers/Phase6Operations.sol";
import {Phase4Operations} from "./helpers/Phase4Operations.sol";

contract Phase6SecurityTest is Phase6Operations {
    uint256 private constant CURVE_ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;

    function testIllegalMigrationDirectionsAndModeCrossing() public {
        for (uint8 from = 1; from <= 3; ++from) {
            for (uint8 to = 1; to <= 3; ++to) {
                if ((from == 1 && to == 2) || (from == 2 && to == 3)) continue;
                PackedUserOperation memory illegal = _legacyOp(Management.MIGRATE, _migration(from, to, 0, 0, 0, 0, ""));
                _reject(accountA, illegal, abi.encodeWithSelector(Management.InvalidManagementPayload.selector));
            }
        }
        PackedUserOperation memory crossing = _legacyOp(Management.MIGRATE, _migration(2, 3, 0, 0, 0, 0, ""));
        _reject(accountA, crossing, abi.encodeWithSelector(QSAccount.PolicySnapshotMismatch.selector));
    }

    function testLegacyMigrationNeedsRegistrationAndReadyCandidate() public {
        PackedUserOperation memory op = _legacyOp(Management.MIGRATE, _migration(1, 2, 0, 0, 0, 0, new bytes(2420)));
        _executionFailure(accountA, op, abi.encodeWithSelector(QSAccount.PQKeyNotReady.selector));
        _prepare("key1");
        _runThrough(accountB, "legacyGuardian");
        bytes32 metadata = bytes32(uint256(Registry.baseSlot(address(accountB))) + 4);
        vm.store(address(accountB), metadata, bytes32(uint256(1)));
        _executionFailure(
            accountB, _case(accountB, "legacyToHybrid"), abi.encodeWithSelector(QSAccount.PQKeyNotReady.selector)
        );
    }

    function testLegacyMigrationTargetAndPoPFailures() public {
        _prepare("key1");
        _runThrough(accountA, "legacyGuardian");
        uint256 checkpoint = vm.snapshotState();
        _executionFailure(
            accountA,
            _case(accountA, "migrateWrongVersion"),
            abi.encodeWithSelector(QSAccount.MigrationTargetMismatch.selector)
        );
        assertTrue(vm.revertToState(checkpoint));
        _executionFailure(
            accountA,
            _case(accountA, "migrateWrongPoPEpoch"),
            abi.encodeWithSelector(QSAccount.InvalidProofOfPossession.selector)
        );
        assertTrue(vm.revertToState(checkpoint));
        _executionFailure(
            accountA,
            _case(accountA, "migrateWrongPoPDomain"),
            abi.encodeWithSelector(QSAccount.InvalidProofOfPossession.selector)
        );
        assertTrue(vm.revertToStateAndDelete(checkpoint));
        _otherMigrationMismatches();
    }

    function _otherMigrationMismatches() private {
        Registry.State memory state = accountA.registryState();
        bytes memory proof = new bytes(2420);
        uint256 checkpoint = vm.snapshotState();
        PackedUserOperation memory op =
            _legacyOp(Management.MIGRATE, _migration(1, 2, bytes32(uint256(1)), 1, state.publicKeyHash, 1, proof));
        _executionFailure(accountA, op, abi.encodeWithSelector(QSAccount.MigrationTargetMismatch.selector));
        assertTrue(vm.revertToState(checkpoint));
        op = _legacyOp(Management.MIGRATE, _migration(1, 2, state.keyId, 1, bytes32(uint256(1)), 1, proof));
        _executionFailure(accountA, op, abi.encodeWithSelector(QSAccount.MigrationTargetMismatch.selector));
        assertTrue(vm.revertToState(checkpoint));
        op = _legacyOp(Management.MIGRATE, _migration(1, 2, state.keyId, 1, state.publicKeyHash, 0, proof));
        _executionFailure(accountA, op, abi.encodeWithSelector(QSAccount.GuardianSetVersionMismatch.selector));
        assertTrue(vm.revertToStateAndDelete(checkpoint));
    }

    function testExternallyTamperedMigrationPoPPreservesNonce() public {
        _prepare("key1");
        _runThrough(accountA, "legacyGuardian");
        PackedUserOperation memory op = _case(accountA, "legacyToHybrid");
        op.callData[op.callData.length - 32] ^= 0x01; // The final ABI padding starts twelve bytes from the end.
        _reject(accountA, op, "");
    }

    function testHybridMigrationRequiresBothLegs() public {
        _prepareAll();
        _runThrough(accountA, "hybridNewKey");
        PackedUserOperation memory op = _case(accountA, "hybridToPQ");
        Signature.Envelope memory env = abi.decode(op.signature, (Signature.Envelope));
        bytes memory ecdsa = env.ecdsaSignature;
        bytes memory mldsa = env.mldsaSignature;
        env.ecdsaSignature = "";
        op.signature = abi.encode(env);
        _reject(accountA, op, abi.encodeWithSelector(Signature.InvalidEnvelope.selector));
        env.ecdsaSignature = ecdsa;
        env.mldsaSignature = "";
        op.signature = abi.encode(env);
        _reject(accountA, op, abi.encodeWithSelector(Signature.InvalidEnvelope.selector));
        env.mldsaSignature = mldsa;
        env.ecdsaSignature[0] ^= 0x01;
        op.signature = abi.encode(env);
        _reject(accountA, op, "");
        env.ecdsaSignature[0] ^= 0x01;
        env.mldsaSignature[0] ^= 0x01;
        op.signature = abi.encode(env);
        _reject(accountA, op, "");
    }

    function testECDSARotationRequiresCurrentOwnerAndValidNewOwnerProof() public {
        _run(accountA, "legacyExecute");
        PackedUserOperation memory op = _case(accountA, "legacyECDSARotate");
        op.signature = _signLegacy(op, "owner2");
        _reject(accountA, op, "");

        address oldSigner = accountA.registryState().ecdsaSigner;
        bytes32 expectedHash = keccak256(abi.encodePacked(oldSigner));
        bytes memory newKey = _publicKey("owner2");
        bytes32 newHash = keccak256(newKey);
        bytes32 digest = _popDigest(accountA, "QuantumSafe.Rotate.v1.PoP", newHash, 0, 0);
        bytes memory valid = _ecdsaSign(digest, "owner2");
        bytes memory wrong = _ecdsaSign(digest, "guardian");
        bytes memory highS = _highS(valid);
        uint256 checkpoint = vm.snapshotState();
        _legacyRotateFailure(expectedHash, 0, newKey, wrong, QSAccount.InvalidProofOfPossession.selector);
        assertTrue(vm.revertToState(checkpoint));
        _legacyRotateFailure(expectedHash, 0, newKey, highS, QSAccount.InvalidProofOfPossession.selector);
        assertTrue(vm.revertToState(checkpoint));
        _legacyRotateFailure(bytes32(uint256(9)), 0, newKey, valid, QSAccount.RotationTargetMismatch.selector);
        assertTrue(vm.revertToState(checkpoint));
        _legacyRotateFailure(expectedHash, 1, newKey, valid, QSAccount.RotationTargetMismatch.selector);
        assertTrue(vm.revertToState(checkpoint));
        _legacyRotateFailure(expectedHash, 0, new bytes(20), valid, QSAccount.InvalidReplacementKey.selector);
        assertTrue(vm.revertToState(checkpoint));
        _legacyRotateFailure(
            expectedHash, 0, abi.encodePacked(oldSigner), valid, QSAccount.InvalidReplacementKey.selector
        );
        assertTrue(vm.revertToStateAndDelete(checkpoint));
    }

    function testHybridRotationRequiresValidPoPAndBothPrecomputations() public {
        _prepare("key1");
        _prepare("g0");
        _prepare("g1");
        _prepare("g2");
        _runThrough(accountA, "hybridGuardian2");
        PackedUserOperation memory op = _case(accountA, "hybridMLDSARotate");
        bytes memory key = _publicKey("key2");
        (address a, address t) = _keyData(keccak256(key));
        uint256 checkpoint = vm.snapshotState();
        _executionFailure(accountA, op, abi.encodeWithSelector(MLDSAValidator.InvalidPrecomputedData.selector, a));
        assertTrue(vm.revertToState(checkpoint));
        Prep.prepareT(keyFactory, key);
        _executionFailure(accountA, op, abi.encodeWithSelector(MLDSAValidator.InvalidPrecomputedData.selector, a));
        assertTrue(vm.revertToState(checkpoint));
        Prep.prepareA(keyFactory, key);
        _executionFailure(accountA, op, abi.encodeWithSelector(MLDSAValidator.InvalidPrecomputedData.selector, t));
        assertTrue(vm.revertToStateAndDelete(checkpoint));
        _prepare("key2");

        Registry.State memory state = accountA.registryState();
        op.callData = Ops.route(
            Management.ROTATE,
            2,
            state.keyId,
            state.policyEpoch,
            abi.encode(2, state.publicKeyHash, state.keyVersion, uint16(0x101), keccak256(key), key, new bytes(2420))
        );
        _directFailure(accountA, op, abi.encodeWithSelector(QSAccount.InvalidProofOfPossession.selector));
        bytes memory guardian = _publicKey("g0");
        op.callData = Ops.route(
            Management.ROTATE,
            2,
            state.keyId,
            state.policyEpoch,
            abi.encode(
                2, state.publicKeyHash, state.keyVersion, uint16(0x101), keccak256(guardian), guardian, new bytes(2420)
            )
        );
        _directFailure(accountA, op, abi.encodeWithSelector(QSAccount.DuplicateGuardianKey.selector));
    }

    function testLegacyRejectsPQRotationAndGuardianCollisions() public {
        _prepare("key1");
        _runThrough(accountA, "legacyGuardian");
        Registry.State memory state = accountA.registryState();
        bytes memory key = _publicKey("key2");
        PackedUserOperation memory op = _legacyOp(
            Management.ROTATE,
            abi.encode(2, state.publicKeyHash, state.keyVersion, uint16(0x101), keccak256(key), key, new bytes(2420))
        );
        _reject(accountA, op, abi.encodeWithSelector(QSAccount.UnsupportedMode.selector, uint8(1)));
        bytes memory guardian = _publicKey("guardian");
        _guardLegacyFailure(1, 1, guardian, QSAccount.DuplicateGuardianKey.selector, true);
        _guardLegacyFailure(1, 1, _publicKey("owner1"), QSAccount.DuplicateGuardianKey.selector, true);
        _guardLegacyFailure(1, 0x101, _publicKey("key1"), QSAccount.DuplicateGuardianKey.selector, true);
        _guardLegacyFailure(3, 1, guardian, Guardians.InvalidGuardianIndex.selector, false);
    }

    function testPQGuardianGateAndDowngrade() public {
        _prepareAll();
        _runThrough(accountA, "hybridExecute");
        uint256 checkpoint = vm.snapshotState();
        _executionFailure(
            accountA,
            _case(accountA, "pqGuardiansMissing"),
            abi.encodeWithSelector(Recovery.PQGuardiansNotReady.selector)
        );
        assertTrue(vm.revertToStateAndDelete(checkpoint));
        _runThrough(accountA, "hybridGuardian1");
        checkpoint = vm.snapshotState();
        _executionFailure(
            accountA,
            _case(accountA, "pqGuardiansNotReady"),
            abi.encodeWithSelector(Recovery.PQGuardiansNotReady.selector)
        );
        assertTrue(vm.revertToStateAndDelete(checkpoint));
        _runThrough(accountA, "pqNewKey");
        _reject(
            accountA, _case(accountA, "pqECDSAGuardian"), abi.encodeWithSelector(Recovery.PQGuardianRequired.selector)
        );
        Registry.State memory state = accountA.registryState();
        PackedUserOperation memory op = _case(accountA, "pqExecute");
        op.nonce = _nonce(accountA);
        for (uint8 to = 1; to <= 3; ++to) {
            op.callData = Ops.route(
                Management.MIGRATE,
                3,
                state.keyId,
                state.policyEpoch,
                _migration(3, to, state.keyId, state.keyVersion, state.publicKeyHash, 4, "")
            );
            _reject(accountA, op, abi.encodeWithSelector(QSAccount.UnsupportedMode.selector, uint8(3)));
        }
        bytes memory newKey = _publicKey("owner1");
        op.callData = Ops.route(
            Management.ROTATE,
            3,
            state.keyId,
            state.policyEpoch,
            abi.encode(1, bytes32(0), state.keyVersion, uint16(1), keccak256(newKey), newKey, new bytes(65))
        );
        _reject(accountA, op, abi.encodeWithSelector(QSAccount.UnsupportedMode.selector, uint8(3)));
    }

    function testRecoveryIsFailClosedForDirectAndRelayedCalls() public {
        Recovery.RecoveryRequest memory request;
        request.mode = 3;
        request.targetSlot = 2;
        request.newAlgorithm = 0x101;
        address relay = makeAddr("recovery relay");
        bytes32 beforeState = _stateHash(accountA);
        uint256 deposit = ep.balanceOf(address(accountA));
        vm.expectRevert(Recovery.RecoveryNotImplemented.selector);
        accountA.approvePQRecovery(request, 0, new bytes(2420));
        vm.prank(relay);
        vm.expectRevert(Recovery.RecoveryNotImplemented.selector);
        accountA.finalizePQRecovery(request, "", "");
        vm.prank(relay);
        vm.expectRevert(Recovery.RecoveryNotImplemented.selector);
        accountA.approvePQRecovery(request, 255, "");
        vm.expectRevert(Recovery.RecoveryNotImplemented.selector);
        accountA.finalizePQRecovery(request, "", new bytes(2420));
        assertEq(_stateHash(accountA), beforeState);
        assertEq(_nonce(accountA), 0);
        assertEq(ep.balanceOf(address(accountA)), deposit);
    }

    function testCrossChainAccountEntryPointAndOperationDomainReplay() public {
        PackedUserOperation memory op = _case(accountA, "legacyExecute");
        uint256 chain = Phase4Operations.CHAIN_ID;
        vm.chainId(chain + 1);
        _reject(accountA, op, "");
        vm.chainId(chain);
        op.sender = address(accountB);
        _reject(accountB, op, "");
        op = _case(accountA, "legacyExecute");
        Signature.Envelope memory env = abi.decode(op.signature, (Signature.Envelope));
        bytes32 opHash = ep.getUserOpHash(op);
        bytes32 wrongEndpoint = Signature.signingDigest(
            Management.domain(0), chain, address(accountA), makeAddr("other EntryPoint"), opHash, env
        );
        env.ecdsaSignature = _ecdsaSign(wrongEndpoint, "owner1");
        op.signature = abi.encode(env);
        _reject(accountA, op, "");
        bytes32 wrongDomain = Signature.signingDigest(
            Management.domain(Management.MIGRATE), chain, address(accountA), address(ep), opHash, env
        );
        env.ecdsaSignature = _ecdsaSign(wrongDomain, "owner1");
        op.signature = abi.encode(env);
        _reject(accountA, op, "");
    }

    function testLegacyMigrationRaceAndStaleSignatures() public {
        _prepare("key1");
        _runThrough(accountA, "legacyGuardian");
        _race(accountA, "legacyToHybrid", "legacyRaceExecute", 0);
        bytes memory mismatch = abi.encodeWithSelector(QSAccount.PolicySnapshotMismatch.selector);
        _reject(accountA, _case(accountA, "legacyRaceExecute"), mismatch);
        _reject(accountA, _case(accountA, "legacyNextEpoch"), mismatch);
    }

    function testHybridMigrationRace() public {
        _prepareAll();
        _runThrough(accountA, "hybridNewKey");
        _race(accountA, "hybridToPQ", "hybridRaceExecute", 0);
    }

    function testRotationRaceAndOldSignerRejection() public {
        _prepareAll();
        _runThrough(accountA, "hybridECDSARotate");
        _reject(accountA, _case(accountA, "hybridOldOwner"), "");
        _runThrough(accountA, "hybridGuardian2");
        uint256 checkpoint = vm.snapshotState();
        _race(accountA, "hybridMLDSARotate", "competingRotation", 0);
        assertEq(accountA.registryState().publicKeyHash, keccak256(_publicKey("key2")));
        assertTrue(vm.revertToState(checkpoint));
        _race(accountA, "hybridMLDSARotate", "rotationRaceExecute", 0);
        assertTrue(vm.revertToStateAndDelete(checkpoint));
        _run(accountA, "hybridMLDSARotate");
        _reject(accountA, _case(accountA, "hybridOldKey"), "");
        _runThrough(accountA, "pqMLDSARotate");
        _reject(accountA, _case(accountA, "pqOldKey"), "");
    }

    function testGuardianChangeRace() public {
        _prepareAll();
        _runThrough(accountA, "hybridGuardian1");
        _race(accountA, "hybridGuardian2", "guardianRaceMigrate", 1);
    }

    function testFuzzMalformedManagementPayloads(uint8 operationSeed, uint8 mutationSeed, uint8 selection) public {
        uint8 operation = 2 + operationSeed % 3;
        uint8 mutation = mutationSeed % 4;
        bytes memory payload;
        if (operation == Management.MIGRATE) {
            uint8 from = mutation == 0 ? 3 : 1;
            uint256 length = mutation == 1 ? uint256(selection) % 64 : 2420;
            payload = _migration(from, 2, 0, 0, 0, 0, new bytes(length));
        } else if (operation == Management.ROTATE) {
            uint256 slot = mutation == 0 ? 3 : 1;
            uint256 length = mutation == 1 ? 66 + uint256(selection) : 65;
            payload = abi.encode(slot, bytes32(0), uint64(0), uint16(1), bytes32(0), new bytes(20), new bytes(length));
        } else {
            uint256 index = mutation == 0 ? 3 + uint256(selection) % 253 : 1;
            uint256 algorithm = mutation == 1 ? 2 + uint256(selection) % 254 : 1;
            payload = abi.encode(uint64(0), index, algorithm, bytes32(0), new bytes(20), new bytes(65));
        }
        if (mutation == 2) {
            assembly ("memory-safe") {
                mstore(payload, sub(mload(payload), 1))
            }
        } else if (mutation == 3) {
            payload = bytes.concat(payload, bytes1(selection));
        }
        bytes4 selector = Management.InvalidManagementPayload.selector;
        if (operation == Management.GUARDIAN_CONFIG && mutation == 0) {
            selector = Guardians.InvalidGuardianIndex.selector;
        }
        if (mutation >= 2) selector = ABI.NonCanonicalABI.selector;
        _reject(accountA, _legacyOp(operation, payload), abi.encodeWithSelector(selector));
    }

    function _legacyRotateFailure(
        bytes32 currentHash,
        uint64 version,
        bytes memory key,
        bytes memory pop,
        bytes4 reason
    ) private {
        PackedUserOperation memory op = _legacyOp(
            Management.ROTATE, abi.encode(1, currentHash, version, uint16(1), keccak256(key), key, pop)
        );
        _executionFailure(accountA, op, abi.encodeWithSelector(reason));
    }

    function _guardLegacyFailure(uint8 index, uint16 algorithm, bytes memory key, bytes4 selector, bool execution)
        private
    {
        uint256 length = algorithm == 1 ? 65 : 2420;
        PackedUserOperation memory op = _legacyOp(
            Management.GUARDIAN_CONFIG, abi.encode(uint64(1), index, algorithm, keccak256(key), key, new bytes(length))
        );
        bytes memory reason = abi.encodeWithSelector(selector);
        if (execution) {
            uint256 checkpoint = vm.snapshotState();
            _executionFailure(accountA, op, reason);
            assertTrue(vm.revertToStateAndDelete(checkpoint));
        } else {
            _reject(accountA, op, reason);
        }
    }

    function _legacyOp(uint8 operation, bytes memory payload) private view returns (PackedUserOperation memory op) {
        op = Ops.make(address(accountA), _nonce(accountA), RECIPIENT, 0, "");
        op.accountGasLimits = bytes32((uint256(500_000) << 128) | 4_500_000);
        op.callData = Ops.route(operation, 1, 0, accountA.registryState().policyEpoch, payload);
        op.signature = _signLegacy(op, "owner1");
    }

    function _migration(
        uint8 from,
        uint8 to,
        bytes32 id,
        uint64 version,
        bytes32 hash,
        uint64 guardians,
        bytes memory pop
    ) private pure returns (bytes memory) {
        return abi.encode(from, to, id, version, hash, guardians, pop);
    }

    function _popDigest(QSAccount account, string memory domain, bytes32 hash, bytes32 id, uint64 version)
        private
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                keccak256(bytes(domain)),
                block.chainid,
                address(account),
                hash,
                id,
                version,
                account.registryState().policyEpoch
            )
        );
    }

    function _highS(bytes memory signature) private pure returns (bytes memory) {
        bytes32 r;
        uint256 s;
        assembly ("memory-safe") {
            r := mload(add(signature, 32))
            s := mload(add(signature, 64))
        }
        return abi.encodePacked(r, bytes32(CURVE_ORDER - s), uint8(signature[64]) == 27 ? uint8(28) : uint8(27));
    }

    function _reject(QSAccount account, PackedUserOperation memory op, bytes memory inner) private {
        bytes32 state = _stateHash(account);
        uint256 nonce = _nonce(account);
        uint256 deposit = ep.balanceOf(address(account));
        if (inner.length == 0) {
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        } else {
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOpWithRevert.selector, 0, "AA23 reverted", inner));
        }
        _handle(op);
        assertEq(_stateHash(account), state);
        assertEq(_nonce(account), nonce);
        assertEq(ep.balanceOf(address(account)), deposit);
    }

    function _directFailure(QSAccount account, PackedUserOperation memory op, bytes memory reason) private {
        bytes32 beforeState = _stateHash(account);
        bytes32 opHash = ep.getUserOpHash(op);
        vm.prank(address(ep));
        vm.expectRevert(reason);
        account.executeUserOp(op, opHash);
        assertEq(_stateHash(account), beforeState);
    }

    function _executionFailure(QSAccount account, PackedUserOperation memory op, bytes memory reason) private {
        bytes32 beforeState = _stateHash(account);
        uint256 nonce = _nonce(account);
        uint256 deposit = ep.balanceOf(address(account));
        vm.recordLogs();
        _handle(op);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 cost = _assertResult(logs, op, false);
        _assertRevertLog(logs, op, reason);
        assertEq(_stateHash(account), beforeState);
        assertEq(_nonce(account), nonce + 1);
        assertEq(ep.balanceOf(address(account)), deposit - cost);
    }

    function _race(QSAccount account, string memory first, string memory second, uint64 guardianDelta) private {
        PackedUserOperation[] memory batch = new PackedUserOperation[](2);
        batch[0] = _case(account, first);
        batch[1] = _case(account, second);
        uint256 checkpoint = vm.snapshotState();
        _run(account, first);
        bytes32 firstOnly = _stateHash(account);
        assertTrue(vm.revertToStateAndDelete(checkpoint));
        uint64 version = account.guardianSetVersion();
        uint64 epoch = account.registryState().policyEpoch;
        uint256 deposit = ep.balanceOf(address(account));
        vm.recordLogs();
        ep.handleOps(batch, payable(Phase4Operations.OWNER));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 cost = _assertResult(logs, batch[0], true) + _assertResult(logs, batch[1], false);
        _assertRevertLog(logs, batch[1], abi.encodeWithSelector(QSAccount.PolicySnapshotMismatch.selector));
        assertEq(_stateHash(account), firstOnly);
        assertEq(_nonce(account), batch[1].nonce + 1);
        assertEq(ep.balanceOf(address(account)), deposit - cost);
        assertEq(account.guardianSetVersion(), version + guardianDelta);
        assertEq(account.registryState().policyEpoch, epoch + 1);
    }
}
