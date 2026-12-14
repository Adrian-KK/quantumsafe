// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test} from "forge-std/Test.sol";
import {Vm, VmSafe} from "forge-std/Vm.sol";
import {IEntryPoint} from "@account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {MLDSAKeyFactory, MLDSAKeys} from "mldsa-solidity/MLDSAKeyFactory.sol";
import {ML_DSA_44} from "mldsa-solidity/IMLDSAVerifier.sol";
import {AccountFactory} from "../src/account/AccountFactory.sol";
import {QuantumSafeAccount} from "../src/account/QuantumSafeAccount.sol";
import {CanonicalABI as ABI} from "../src/codec/CanonicalABI.sol";
import {ManagementCodec as Management} from "../src/codec/ManagementCodec.sol";
import {SignatureEnvelopeCodec as Signature} from "../src/codec/SignatureEnvelopeCodec.sol";
import {StorageMode, LEGACY, HYBRID, PQ} from "../src/registry/AccountPolicy.sol";
import {KeyRegistryStorage as Registry} from "../src/registry/KeyRegistryStorage.sol";
import {MLDSAValidator} from "../src/validators/MLDSAValidator.sol";
import {EntryPointFixture} from "./helpers/EntryPointFixture.sol";
import {LegacyUserOp as Ops} from "./helpers/LegacyUserOp.sol";
import {MLDSAFixtures as Fixtures} from "./helpers/MLDSAFixtures.sol";
import {MLDSAPreparation as Prep} from "./helpers/MLDSAPreparation.sol";
import {Phase4Operations as Phase4} from "./helpers/Phase4Operations.sol";

contract Phase5ValidationTest is Test {
    IEntryPoint internal ep;
    MLDSAKeyFactory internal keyFactory;
    MLDSAValidator internal validator;
    QuantumSafeAccount internal accountA;
    QuantumSafeAccount internal accountB;
    address internal constant RECIPIENT = address(0xBEEF);
    uint48 private constant START = 1_796_342_300;
    uint48 private constant END = 1_796_342_500;
    string private constant VECTORS = "./test/fixtures/phase5-userops.json";
    uint256 private constant CURVE_ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;

    function setUp() public {
        vm.chainId(Phase4.CHAIN_ID);
        vm.fee(1 gwei);
        vm.txGasPrice(2 gwei);
        ep = EntryPointFixture.mount();
        // These deployments match Anvil's public test sender and CREATE nonces.
        vm.startBroadcast(Phase4.OWNER);
        keyFactory = new MLDSAKeyFactory();
        validator = new MLDSAValidator(address(keyFactory));
        AccountFactory factoryA = new AccountFactory(ep, StorageMode.A, validator, 48 hours);
        AccountFactory factoryB = new AccountFactory(ep, StorageMode.B, validator, 48 hours);
        vm.stopBroadcast();
        accountA = factoryA.createAccount(Phase4.OWNER, Phase4.SALT);
        accountB = factoryB.createAccount(Phase4.OWNER, Phase4.SALT);
        vm.deal(address(this), 2 ether);
        _register(accountA);
        _register(accountB);
        _handle(_execute(accountA, "Legacy", LEGACY, 1, 1, 0, 0));
        _handle(_execute(accountB, "Legacy", LEGACY, 1, 1, 0, 0));
    }

    function testHybridWindowEndpointsAndOutside() public {
        _switchMode(accountA, HYBRID);
        _assertWindow(_execute(accountA, "HybridWindow", HYBRID, 2, 1, START, END));
    }

    function testPQWindowEndpointsAndOutside() public {
        _enterPQ(accountA);
        _assertWindow(_execute(accountA, "PQWindow", PQ, 3, 1, START, END));
    }

    function testHybridTimeFieldTamperingAndReversedInterval() public {
        _switchMode(accountA, HYBRID);
        _assertTimeTampering(_hybrid(accountA));
    }

    function testPQTimeFieldTamperingAndReversedInterval() public {
        _enterPQ(accountA);
        _assertTimeTampering(_pq(accountA));
    }

    function testHybridHighSAndIllegalV() public {
        _switchMode(accountA, HYBRID);
        PackedUserOperation memory op = _hybrid(accountA);
        Signature.Envelope memory env = abi.decode(op.signature, (Signature.Envelope));
        bytes32 r;
        bytes32 s;
        bytes memory original = env.ecdsaSignature;
        assembly ("memory-safe") {
            r := mload(add(original, 32))
            s := mload(add(original, 64))
        }
        uint8 v = uint8(original[64]);
        env.ecdsaSignature = abi.encodePacked(r, bytes32(CURVE_ORDER - uint256(s)), v == 27 ? uint8(28) : uint8(27));
        op.signature = abi.encode(env);
        _fail(op, "AA24 signature error");
        original[64] = 0x1d;
        env.ecdsaSignature = original;
        op.signature = abi.encode(env);
        _failAccount(op, abi.encodeWithSelector(Signature.InvalidEnvelope.selector));
    }

    function testRegisteredModeAAndModeBExecuteAllThreePolicies() public {
        assertEq(accountA.publicKeyCopy(), _field("aPop", "pk"));
        assertEq(accountB.publicKeyCopy().length, 0);
        assertEq(RECIPIENT.balance, 2 wei);
        _assertExecutePolicies(accountA);
        _assertExecutePolicies(accountB);
        assertEq(RECIPIENT.balance, 6 wei);
    }

    function testHybridRejectsMissingAndInvalidLegs() public {
        _switchMode(accountA, HYBRID);
        PackedUserOperation memory op = _hybrid(accountA);
        Signature.Envelope memory env = abi.decode(op.signature, (Signature.Envelope));
        bytes memory ecdsa = env.ecdsaSignature;
        bytes memory mldsa = env.mldsaSignature;
        bytes memory invalid = abi.encodeWithSelector(Signature.InvalidEnvelope.selector);

        env.mldsaSignature = "";
        op.signature = abi.encode(env);
        _failAccount(op, invalid);
        env.mldsaSignature = new bytes(2420);
        op.signature = abi.encode(env);
        _fail(op, "AA24 signature error");
        env.mldsaSignature = _field("aHybridTamperedMldsa", "sig");
        op.signature = abi.encode(env);
        _fail(op, "AA24 signature error");

        env.mldsaSignature = mldsa;
        env.ecdsaSignature = "";
        op.signature = abi.encode(env);
        _failAccount(op, invalid);
        env.ecdsaSignature = _dummyECDSA();
        op.signature = abi.encode(env);
        _fail(op, "AA24 signature error");
        env.ecdsaSignature = _field("aHybridTamperedEcdsa", "sig");
        op.signature = abi.encode(env);
        _fail(op, "AA24 signature error");
        assertNotEq(ecdsa, env.ecdsaSignature);
    }

    function testWrongECDSAStillCallsMLDSAAndPreservesTimeBits() public {
        _switchMode(accountA, HYBRID);
        PackedUserOperation memory op = _execute(accountA, "HybridWindow", HYBRID, 2, 1, START, END);
        bytes32 userOpHash = ep.getUserOpHash(op);
        (uint256 validationData, uint256 validGas) = _measureValidation(accountA, op, userOpHash);
        assertEq(validationData, Signature.packValidationData(false, END, START));
        Signature.Envelope memory env = abi.decode(op.signature, (Signature.Envelope));
        env.ecdsaSignature = _dummyECDSA();
        op.signature = abi.encode(env);
        bytes32 pkHash = accountA.registryState().publicKeyHash;
        vm.expectCall(
            address(validator),
            abi.encodeCall(
                validator.verifyRegistered, (pkHash, bytes32(_field("aHybridWindowMldsa", "msg")), env.mldsaSignature)
            ),
            1
        );
        (uint256 failed, uint256 failedGas) = _measureValidation(accountA, op, userOpHash);
        assertEq(failed, Signature.packValidationData(true, END, START));
        assertGt(failedGas, 2_600_000);
        assertApproxEqAbs(failedGas, validGas, 25_000);
    }

    function testHybridBindsBothLegsToTheSameUserOperation() public {
        _switchMode(accountA, HYBRID);
        PackedUserOperation memory op = _hybrid(accountA);
        PackedUserOperation memory other = _execute(accountA, "HybridOther", HYBRID, 2, 2, 0, 0);
        assertNotEq(ep.getUserOpHash(op), ep.getUserOpHash(other));
        uint256 checkpoint = vm.snapshotState();
        _handle(other);
        assertEq(RECIPIENT.balance, 4 wei);
        assertTrue(vm.revertToStateAndDelete(checkpoint));

        Signature.Envelope memory env = abi.decode(op.signature, (Signature.Envelope));
        Signature.Envelope memory otherEnv = abi.decode(other.signature, (Signature.Envelope));
        env.mldsaSignature = _field("aHybridSplicedMldsa", "sig");
        assertEq(env.mldsaSignature, otherEnv.mldsaSignature);
        op.signature = abi.encode(env);
        _fail(op, "AA24 signature error");
        other.signature = _hybrid(accountA).signature;
        _fail(other, "AA24 signature error");
    }

    function testHybridDigestBindsDomainChainAccountEntryPointAndVersion() public {
        _switchMode(accountA, HYBRID);
        PackedUserOperation memory op = _hybrid(accountA);
        Signature.Envelope memory env = abi.decode(op.signature, (Signature.Envelope));
        bytes32 hash = ep.getUserOpHash(op);
        bytes32 domain = Management.domain(Management.EXECUTE);
        bytes32 pkHash = accountA.registryState().publicKeyHash;
        uint256 chain = Phase4.CHAIN_ID;
        address entry = address(ep);
        bytes32[5] memory digests;
        digests[0] = Signature.signingDigest(Management.domain(Management.REGISTER), chain, op.sender, entry, hash, env);
        digests[1] = Signature.signingDigest(domain, chain + 1, op.sender, entry, hash, env);
        digests[2] = Signature.signingDigest(domain, chain, address(accountB), entry, hash, env);
        digests[3] = Signature.signingDigest(domain, chain, op.sender, address(1), hash, env);
        env.version++;
        digests[4] = Signature.signingDigest(domain, chain, op.sender, entry, hash, env);
        for (uint256 i; i < digests.length; ++i) {
            assertFalse(validator.verifyRegistered(pkHash, digests[i], env.mldsaSignature));
        }
        op.signature = abi.encode(env);
        _failAccount(op, abi.encodeWithSelector(Signature.InvalidEnvelope.selector));
    }

    function testLegacyControlTamperedSignature() public {
        PackedUserOperation memory op = _execute(accountA, "Legacy", LEGACY, 1, 1, 0, 0);
        Signature.Envelope memory env = abi.decode(op.signature, (Signature.Envelope));
        env.ecdsaSignature = _field("aLegacyTamperedEcdsa", "sig");
        op.signature = abi.encode(env);
        (uint256 result,) = _measureValidation(accountA, op, ep.getUserOpHash(op));
        assertEq(result, Signature.SIG_VALIDATION_FAILED);
    }

    function testHybridAndPQRejectLegacyEnvelopesEvenWithSignerInPQSlot() public {
        _switchMode(accountA, HYBRID);
        PackedUserOperation memory op = _hybrid(accountA);
        op.signature = Phase4.sign(ep, op, Management.EXECUTE, 2);
        bytes memory mismatch = abi.encodeWithSelector(QuantumSafeAccount.PolicySnapshotMismatch.selector);
        _failAccount(op, mismatch);

        _enterPQ(accountA);
        op = _pq(accountA);
        op.signature = Phase4.sign(ep, op, Management.EXECUTE, 2);
        _failAccount(op, mismatch);
        vm.store(address(accountA), Registry.baseSlot(address(accountA)), bytes32(uint256(uint160(Phase4.OWNER))));
        _failAccount(op, mismatch);
    }

    function testPQRejectsMixedAndTamperedSignatures() public {
        _enterPQ(accountA);
        PackedUserOperation memory op = _pq(accountA);
        Signature.Envelope memory env = abi.decode(op.signature, (Signature.Envelope));
        env.mldsaSignature = _field("aPQTamperedMldsa", "sig");
        op.signature = abi.encode(env);
        _fail(op, "AA24 signature error");
        env.ecdsaSignature = _dummyECDSA();
        op.signature = abi.encode(env);
        _failAccount(op, abi.encodeWithSelector(Signature.InvalidEnvelope.selector));
    }

    function testSnapshotRejectsStaleEpochWrongKeyIdAndWrongHeaderMode() public {
        _switchMode(accountA, HYBRID);
        PackedUserOperation memory op = _hybrid(accountA);
        Signature.Envelope memory env = abi.decode(op.signature, (Signature.Envelope));
        bytes32 keyId = env.keyId;
        bytes memory valid = op.signature;
        bytes memory mismatch = abi.encodeWithSelector(QuantumSafeAccount.PolicySnapshotMismatch.selector);
        env.policyEpoch--;
        op.signature = abi.encode(env);
        _failAccount(op, mismatch);
        env.policyEpoch++;
        env.keyId = bytes32(uint256(keyId) ^ 1);
        op.signature = abi.encode(env);
        _failAccount(op, mismatch);
        op.signature = valid;
        bytes memory validCall = op.callData;
        bytes memory payload = abi.encode(RECIPIENT, 1, bytes(""));
        op.callData = Ops.route(Management.EXECUTE, HYBRID, env.keyId, 2, payload);
        _failAccount(op, mismatch);
        op.callData = Ops.route(Management.EXECUTE, PQ, keyId, 2, payload);
        _failAccount(op, mismatch);
        op.callData = validCall;
        bytes32 policySlot = bytes32(uint256(Registry.baseSlot(op.sender)) + 1);
        vm.store(op.sender, policySlot, bytes32(uint256(0x0302)));
        _failAccount(op, mismatch);
    }

    function testHybridAndPQRejectUnreadyRegistryInBothEntrypoints() public {
        _switchMode(accountA, HYBRID);
        _enterPQ(accountB);
        vm.expectCall(address(validator), abi.encodePacked(validator.verifyRegistered.selector), 0);
        _assertUnready(_hybrid(accountA));
        _assertUnready(_pq(accountB));
    }

    function testNonLegacyRegisterAndDeferredOperationsFailClosed() public {
        _switchMode(accountA, HYBRID);
        _assertUnsupported(_hybrid(accountA), HYBRID);
        _enterPQ(accountB);
        _assertUnsupported(_pq(accountB), PQ);
    }

    function testHybridSameBundleRejectsSecondExecutionAfterEpochChanges() public {
        _switchMode(accountA, HYBRID);
        vm.etch(RECIPIENT, address(new Phase5PolicyCallback(address(this))).code);
        PackedUserOperation[] memory bundle = new PackedUserOperation[](2);
        bundle[0] = _hybrid(accountA);
        bundle[1] = _execute(accountA, "HybridNext", HYBRID, 3, 1, 0, 0);
        vm.expectEmit(true, true, false, true, address(ep));
        emit IEntryPoint.UserOperationRevertReason(
            ep.getUserOpHash(bundle[1]),
            bundle[1].sender,
            3,
            abi.encodeWithSelector(QuantumSafeAccount.PolicySnapshotMismatch.selector)
        );
        ep.handleOps(bundle, payable(Phase4.OWNER));
        assertEq(accountA.registryState().policyEpoch, 3);
        assertEq(ep.getNonce(address(accountA), 0), 4);
        assertEq(RECIPIENT.balance, 3 wei);
    }

    function changeEpochForTest(address sender) external {
        assertEq(msg.sender, RECIPIENT);
        assertEq(sender, address(accountA));
        vm.store(sender, bytes32(uint256(Registry.baseSlot(sender)) + 1), bytes32(uint256(0x0302)));
    }

    function testHybridAndPQSelfPaidPrefund() public {
        _switchMode(accountA, HYBRID);
        _assertPrefund(accountA, _hybrid(accountA));
        _enterPQ(accountB);
        _assertPrefund(accountB, _pq(accountB));
    }

    function testFuzzRejectsMalformedEnvelope(uint16 shortBy, uint8 invalidMode, uint64 epoch, bytes32 otherKey)
        public
    {
        _switchMode(accountA, HYBRID);
        PackedUserOperation memory op = _hybrid(accountA);
        bytes memory original = op.signature;
        bytes memory truncated = bytes.concat(original);
        uint256 size = truncated.length - bound(shortBy, 1, truncated.length);
        assembly ("memory-safe") { mstore(truncated, size) }
        op.signature = truncated;
        bytes memory invalid = abi.encodeWithSelector(Signature.InvalidEnvelope.selector);
        _failAccount(op, invalid);

        Signature.Envelope memory env = abi.decode(original, (Signature.Envelope));
        env.mode = uint8(bound(invalidMode, 4, 255));
        op.signature = abi.encode(env);
        _failAccount(op, invalid);
        env.mode = HYBRID;
        bytes32 keyId = env.keyId;
        env.keyId = bytes32(0);
        op.signature = abi.encode(env);
        _failAccount(op, invalid);
        bytes memory mismatch = abi.encodeWithSelector(QuantumSafeAccount.PolicySnapshotMismatch.selector);
        env.keyId = otherKey == keyId || otherKey == bytes32(0) ? ~keyId : otherKey;
        op.signature = abi.encode(env);
        _failAccount(op, mismatch);
        env.keyId = keyId;
        env.policyEpoch = epoch == 2 ? 3 : epoch;
        op.signature = abi.encode(env);
        _failAccount(op, mismatch);
        env.policyEpoch = 2;
        bytes memory bounds = abi.encode(env);
        bytes memory nonCanonical = abi.encodeWithSelector(ABI.NonCanonicalABI.selector);
        // The outer tuple offset and memory length precede the validAfter and validUntil words.
        assembly ("memory-safe") { mstore(add(bounds, 0xc0), shl(48, 1)) }
        op.signature = bounds;
        _failAccount(op, nonCanonical);
        assembly ("memory-safe") {
            mstore(add(bounds, 0xc0), 0)
            mstore(add(bounds, 0xe0), shl(48, 1))
        }
        _failAccount(op, nonCanonical);
        env.validAfter = type(uint48).max;
        env.validUntil = 1;
        op.signature = abi.encode(env);
        _failAccount(op, invalid);
    }

    function _assertExecutePolicies(QuantumSafeAccount account) private {
        uint256 beforeBalance = RECIPIENT.balance;
        vm.expectEmit(true, true, true, false, address(ep));
        PackedUserOperation memory hybrid = _hybrid(account);
        emit IEntryPoint.UserOperationEvent(ep.getUserOpHash(hybrid), address(account), address(0), 2, true, 0, 0);
        _enterPQ(account);
        assertEq(RECIPIENT.balance, beforeBalance + 1);
        assertEq(ep.getNonce(address(account), 0), 3);
        _handle(_pq(account));
        assertEq(RECIPIENT.balance, beforeBalance + 2);
        assertEq(ep.getNonce(address(account), 0), 4);
    }

    function _assertUnready(PackedUserOperation memory op) private {
        bytes32 base = Registry.baseSlot(op.sender);
        bytes32[4] memory slots = [
            bytes32(uint256(base) + 4),
            bytes32(uint256(base) + 4),
            bytes32(uint256(base) + 3),
            bytes32(uint256(base) + 2)
        ];
        bytes32[4] memory values = [bytes32(uint256(1)), bytes32(uint256(1 | (1 << 64) | (1 << 72))), 0, 0];
        bytes32 hash = ep.getUserOpHash(op);
        bytes memory reason = abi.encodeWithSelector(QuantumSafeAccount.PQKeyNotReady.selector);
        for (uint256 i; i < slots.length; ++i) {
            bytes32 original = vm.load(op.sender, slots[i]);
            vm.store(op.sender, slots[i], values[i]);
            _failAccount(op, reason);
            vm.prank(address(ep));
            vm.expectRevert(reason);
            QuantumSafeAccount(payable(op.sender)).executeUserOp(op, hash);
            vm.store(op.sender, slots[i], original);
        }
    }

    function _assertUnsupported(PackedUserOperation memory op, uint8 mode) private {
        op.callData = Ops.route(Management.REGISTER, mode, bytes32(0), 2, "");
        _failAccount(op, abi.encodeWithSelector(QuantumSafeAccount.UnsupportedMode.selector, mode));
        vm.store(op.sender, bytes32(uint256(Registry.baseSlot(op.sender)) + 1), bytes32(uint256(0x02ff)));
        for (uint8 operation = Management.MIGRATE; operation <= Management.GUARDIAN_CONFIG; ++operation) {
            op.callData = Ops.route(operation, mode, bytes32(0), 2, "");
            _failAccount(op, abi.encodeWithSelector(QuantumSafeAccount.UnsupportedMode.selector, uint8(255)));
        }
        op.callData = Ops.route(Management.EXECUTE, mode, bytes32(0), 2, "");
        _failAccount(op, abi.encodeWithSelector(QuantumSafeAccount.UnsupportedMode.selector, uint8(255)));
    }

    function _assertPrefund(QuantumSafeAccount account, PackedUserOperation memory op) private {
        uint256 deposit = ep.balanceOf(op.sender);
        uint256 balance = op.sender.balance;
        bytes32 hash = ep.getUserOpHash(op);
        vm.prank(address(ep));
        assertEq(account.validateUserOp(op, hash, 0.1 ether), 0);
        assertEq(ep.balanceOf(op.sender), deposit + 0.1 ether);
        assertEq(op.sender.balance, balance - 0.1 ether);
    }

    function _measureValidation(QuantumSafeAccount account, PackedUserOperation memory op, bytes32 hash)
        internal
        returns (uint256 data, uint256 gasUsed)
    {
        vm.prank(address(ep));
        data = account.validateUserOp(op, hash, 0);
        gasUsed = vm.lastCallGas().gasTotalUsed;
    }

    function _field(string memory name, string memory field) private view returns (bytes memory) {
        return _field(vm.readFile(VECTORS), name, field);
    }

    function _dummyECDSA() private pure returns (bytes memory) {
        return abi.encodePacked(bytes32(0), bytes32(0), uint8(27));
    }

    function testAuditLegacyModeA() public {
        _auditLegacy(accountA);
    }

    function testAuditLegacyModeB() public {
        _auditLegacy(accountB);
    }

    function testAuditHybridModeA() public {
        _auditHybrid(accountA);
    }

    function testAuditHybridModeB() public {
        _auditHybrid(accountB);
    }

    function testAuditPQModeA() public {
        _auditPQ(accountA);
    }

    function testAuditPQModeB() public {
        _auditPQ(accountB);
    }

    function testAuditStorageModesHaveEqualWorkForTheSameMLDSAInput() public {
        _switchMode(accountA, HYBRID);
        _switchMode(accountB, HYBRID);
        bytes memory signature = _field("aHybridOtherMldsa", "sig");
        uint256 hybridA = _measureMatchedMLDSAInput(accountA, _hybrid(accountA), signature);
        uint256 hybridB = _measureMatchedMLDSAInput(accountB, _hybrid(accountB), signature);
        // The 100 gas tolerance only covers zero/nonzero calldata billing drift (36 gas) in
        // vm.lastCallGas().gasTotalUsed across Forge versions. Mode A's 41-slot public-key copy
        // read costs 4,100 to 86,100 gas. Anvil callTracer checks exact equality (phase5_anvil.py:234).
        assertApproxEqAbs(hybridA, hybridB, 100);
        _enterPQ(accountA);
        _enterPQ(accountB);
        uint256 pqA = _measureMatchedMLDSAInput(accountA, _pq(accountA), signature);
        uint256 pqB = _measureMatchedMLDSAInput(accountB, _pq(accountB), signature);
        assertApproxEqAbs(pqA, pqB, 100);
        emit log_named_uint("matched-input Hybrid validation gas A and B", hybridA);
        emit log_named_uint("matched-input PQ validation gas A and B", pqA);
    }

    function _measureMatchedMLDSAInput(
        QuantumSafeAccount account,
        PackedUserOperation memory op,
        bytes memory signature
    ) private returns (uint256) {
        Signature.Envelope memory env = abi.decode(op.signature, (Signature.Envelope));
        // Both operations reject after verifying the same ML-DSA bytes against different digests.
        env.mldsaSignature = signature;
        if (env.mode == HYBRID) env.ecdsaSignature = _dummyECDSA();
        op.signature = abi.encode(env);
        bytes32 hash = ep.getUserOpHash(op);
        // Prime the account, adapter and data contracts so both samples use the same warm inputs.
        _measureValidation(account, op, hash);
        (uint256 result, uint256 used) = _measureValidation(account, op, hash);
        assertEq(result, Signature.SIG_VALIDATION_FAILED);
        assertGt(used, 2_600_000);
        return used;
    }

    function _auditLegacy(QuantumSafeAccount account) private {
        PackedUserOperation memory op = _execute(account, "Legacy", LEGACY, 1, 1, 0, 0);
        op.nonce = 2;
        op.signature = Phase4.sign(ep, op, Management.EXECUTE, 2);
        _audit(account, op, LEGACY, _name(account, "Legacy"));
    }

    function _auditHybrid(QuantumSafeAccount account) private {
        _switchMode(account, HYBRID);
        _audit(account, _hybrid(account), HYBRID, _name(account, "Hybrid"));
    }

    function _auditPQ(QuantumSafeAccount account) private {
        _enterPQ(account);
        _audit(account, _pq(account), PQ, _name(account, "PQ"));
    }

    function _audit(QuantumSafeAccount account, PackedUserOperation memory op, uint8 mode, string memory label)
        private
    {
        address sender = address(account);
        bytes32 hash = ep.getUserOpHash(op);
        bytes32 base = Registry.baseSlot(sender);
        (address a, address t) =
            MLDSAKeys.addressesOf(address(keyFactory), ML_DSA_44, account.registryState().publicKeyHash);
        _coolValidationInputs(sender, a, t);

        // Phase 4 N5 convention: pre-funded account, no missingAccountFunds.
        vm.record();
        vm.startStateDiffRecording();
        (uint256 result, uint256 used) = _measureValidation(account, op, hash);
        Vm.AccountAccess[] memory accesses = vm.stopAndReturnStateDiff();
        assertEq(result, 0);
        emit log_named_uint(string.concat(label, " Foundry validation frame gas"), used);
        _assertValidationSlots(sender, base, mode);
        _assertReadyAccesses(accesses, a, t, mode);
        _assertNoStorage(address(validator));
        _assertNoStorage(address(keyFactory));
        _assertNoStorage(a);
        _assertNoStorage(t);

        // Record the successful handleOps gas before mutating the memory envelope for the opcode trace.
        uint256 checkpoint = vm.snapshotState();
        _coolValidationInputs(sender, a, t);
        vm.coolSlot(sender, bytes32(0));
        _handle(op);
        emit log_named_uint(string.concat(label, " Foundry handleOps frame gas"), vm.lastCallGas().gasTotalUsed);
        assertTrue(vm.revertToState(checkpoint));
        _coolValidationInputs(sender, a, t);
        vm.coolSlot(sender, bytes32(0));
        vm.cool(RECIPIENT);
        vm.prank(address(ep));
        account.executeUserOp(op, hash);
        emit log_named_uint(
            string.concat(label, " Foundry standalone execution frame gas"), vm.lastCallGas().gasTotalUsed
        );
        assertTrue(vm.revertToStateAndDelete(checkpoint));
        _assertValidationOpcodes(account, op, hash, mode, a, t);
    }

    function _coolValidationInputs(address sender, address a, address t) private {
        vm.cool(sender);
        vm.cool(address(validator));
        vm.cool(a);
        vm.cool(t);
        uint256 base = uint256(Registry.baseSlot(sender));
        for (uint256 i; i < 5; ++i) {
            vm.coolSlot(sender, bytes32(base + i));
        }
    }

    function _assertValidationSlots(address sender, bytes32 base, uint8 mode) private {
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(sender);
        assertEq(writes.length, 0);
        uint256 seen;
        for (uint256 i; i < reads.length; ++i) {
            uint256 offset = uint256(reads[i]) - uint256(base);
            assertLt(offset, 5);
            seen |= 1 << offset;
        }
        assertEq(seen, mode == LEGACY ? 0x03 : mode == HYBRID ? 0x1f : 0x1e);
        emit log_named_uint("account registry slot bitset", seen);
    }

    function _assertNoStorage(address target) private {
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(target);
        assertEq(reads.length, 0);
        assertEq(writes.length, 0);
    }

    function _assertReadyAccesses(Vm.AccountAccess[] memory accesses, address a, address t, uint8 mode) private {
        uint256 probes;
        for (uint256 i; i < accesses.length; ++i) {
            Vm.AccountAccess memory access = accesses[i];
            if (access.accessor != address(validator) || access.kind == VmSafe.AccountAccessKind.Resume) continue;
            assertTrue(
                access.kind == VmSafe.AccountAccessKind.Extcodesize
                    || access.kind == VmSafe.AccountAccessKind.Extcodehash
                    || access.kind == VmSafe.AccountAccessKind.Extcodecopy
            );
            assertTrue(access.account == a || access.account == t);
            assertTrue(access.initialized);
            ++probes;
        }
        assertEq(probes, mode == LEGACY ? 0 : 11);
        emit log_named_uint("adapter precomputed code accesses", probes);
    }

    function _assertValidationOpcodes(
        QuantumSafeAccount account,
        PackedUserOperation memory op,
        bytes32 hash,
        uint8 mode,
        address a,
        address t
    ) private {
        if (mode != LEGACY) {
            // Phase 4's oversized hint count preserves all five code copies and bounds debugger memory.
            Signature.Envelope memory env = abi.decode(op.signature, (Signature.Envelope));
            env.mldsaSignature[2419] = 0xff;
            op.signature = abi.encode(env);
        }
        vm.startDebugTraceRecording();
        (uint256 result,) = _measureValidation(account, op, hash);
        vm.pauseGasMetering();
        Vm.DebugStep[] memory steps = vm.stopAndReturnDebugTraceRecording();
        assertEq(result, mode == LEGACY ? 0 : Signature.SIG_VALIDATION_FAILED);
        uint256 ecdsaCalls;
        uint256 mldsaCalls;
        uint256 copies;
        address[5] memory targets = [a, t, t, t, a];
        uint256[5] memory offsets = [uint256(0), 0, 1, 65, 1];
        uint256[5] memory sizes = [uint256(1), 1, 64, 3072, 12288];
        for (uint256 i; i < steps.length; ++i) {
            Vm.DebugStep memory step = steps[i];
            if (step.contractAddr == address(account)) {
                _assertAllowedOpcode(step.opcode);
                assertFalse(_isExtCode(step.opcode));
                if (step.opcode == 0x5a) assertEq(steps[i + 1].opcode, 0xfa);
                if (!_isCall(step.opcode)) continue;
                assertEq(step.opcode, 0xfa);
                if (step.stack[1] == 1) {
                    ++ecdsaCalls;
                } else {
                    assertEq(step.stack[1], uint256(uint160(address(validator))));
                    ++mldsaCalls;
                }
            } else if (step.contractAddr == address(validator)) {
                _assertAllowedOpcode(step.opcode);
                assertFalse(_isCall(step.opcode) || step.opcode == 0x54 || step.opcode == 0x5a);
                if (_isExtCode(step.opcode)) {
                    assertTrue(step.stack[0] == uint256(uint160(a)) || step.stack[0] == uint256(uint160(t)));
                }
                if (step.opcode == 0x3c) {
                    assertLt(copies, targets.length);
                    assertEq(step.stack[0], uint256(uint160(targets[copies])));
                    assertEq(step.stack[2], offsets[copies]);
                    assertEq(step.stack[3], sizes[copies]);
                    ++copies;
                }
            }
        }
        assertEq(ecdsaCalls, mode == PQ ? 0 : 1);
        assertEq(mldsaCalls, mode == LEGACY ? 0 : 1);
        assertEq(copies, mode == LEGACY ? 0 : 5);
        emit log_named_uint("STATICCALL ecrecover", ecdsaCalls);
        emit log_named_uint("STATICCALL MLDSAValidator", mldsaCalls);
        emit log_named_uint("A/T EXTCODECOPY offsets asserted", copies);
        vm.resumeGasMetering();
    }

    function _assertAllowedOpcode(uint8 opcode) private pure {
        assertFalse(
            opcode == 0x31 || opcode == 0x32 || opcode == 0x3a || (opcode >= 0x40 && opcode <= 0x45)
                || (opcode >= 0x47 && opcode <= 0x4b) || opcode == 0x55 || opcode == 0x5c || opcode == 0x5d
                || opcode == 0xa7 || opcode == 0xf0 || opcode == 0xf5 || opcode == 0xfe || opcode == 0xff
        );
    }

    function _isExtCode(uint8 opcode) private pure returns (bool) {
        return opcode == 0x3b || opcode == 0x3c || opcode == 0x3f;
    }

    function _isCall(uint8 opcode) private pure returns (bool) {
        return opcode == 0xf1 || opcode == 0xf2 || opcode == 0xf4 || opcode == 0xfa;
    }

    function _assertWindow(PackedUserOperation memory op) private {
        vm.warp(START - 1);
        _fail(op, "AA22 expired or not due");
        vm.warp(END + 1);
        _fail(op, "AA22 expired or not due");
        uint256 checkpoint = vm.snapshotState();
        vm.warp(START);
        _handle(op);
        assertEq(ep.getNonce(op.sender, 0), op.nonce + 1);
        assertTrue(vm.revertToStateAndDelete(checkpoint));
        vm.warp(END);
        _handle(op);
        assertEq(ep.getNonce(op.sender, 0), op.nonce + 1);
    }

    function _assertTimeTampering(PackedUserOperation memory op) private {
        Signature.Envelope memory env = abi.decode(op.signature, (Signature.Envelope));
        env.validUntil = type(uint48).max;
        op.signature = abi.encode(env);
        _fail(op, "AA24 signature error");
        env.validUntil = 0;
        env.validAfter = 1;
        op.signature = abi.encode(env);
        _fail(op, "AA24 signature error");
        env.validAfter = 2;
        env.validUntil = 1;
        op.signature = abi.encode(env);
        _failAccount(op, abi.encodeWithSelector(Signature.InvalidEnvelope.selector));
    }

    function _register(QuantumSafeAccount account) private {
        string memory vectors = vm.readFile(VECTORS);
        string memory name = _name(account, "Pop");
        bytes memory pk = _field(vectors, name, "pk");
        Phase4.Proof memory proof =
            Phase4.Proof(pk, bytes32(_field(vectors, name, "msg")), _field(vectors, name, "sig"));
        Prep.prepareA(keyFactory, pk);
        Prep.prepareT(keyFactory, pk);
        ep.depositTo{value: 1 ether}(address(account));
        vm.deal(address(account), 1 ether);
        PackedUserOperation memory op =
            Phase4.registerOp(ep, address(account), 0, 1, Phase4.payload(address(account), 0, proof));
        Signature.Envelope memory env = abi.decode(op.signature, (Signature.Envelope));
        assertEq(env.ecdsaSignature, _field(vectors, _name(account, "RegisterEcdsa"), "sig"));
        _handle(op);
        Registry.State memory state = account.registryState();
        assertEq(state.mode, LEGACY);
        assertEq(state.policyEpoch, 2);
        assertEq(state.keyVersion, 1);
        assertEq(state.keyId, account.derivedKeyId());
        assertEq(state.publicKeyHash, keccak256(pk));
        assertEq(state.paramSet, 0);
        assertTrue(state.ready);
        assertEq(ep.getNonce(address(account), 0), 1);
    }

    function _switchMode(QuantumSafeAccount account, uint8 mode) internal {
        bytes32 base = Registry.baseSlot(address(account));
        bytes32 policySlot = bytes32(uint256(base) + 1);
        uint256 policy = uint256(vm.load(address(account), policySlot));
        vm.store(address(account), policySlot, bytes32((policy & ~uint256(0xff)) | mode));
        if (mode == PQ) vm.store(address(account), base, bytes32(0));
    }

    function _enterPQ(QuantumSafeAccount account) internal {
        _switchMode(account, HYBRID);
        _handle(_hybrid(account));
        _switchMode(account, PQ);
    }

    function _hybrid(QuantumSafeAccount account) internal view returns (PackedUserOperation memory) {
        return _execute(account, "Hybrid", HYBRID, 2, 1, 0, 0);
    }

    function _pq(QuantumSafeAccount account) internal view returns (PackedUserOperation memory) {
        return _execute(account, "PQ", PQ, 3, 1, 0, 0);
    }

    function _execute(
        QuantumSafeAccount account,
        string memory name,
        uint8 mode,
        uint256 nonce,
        uint256 value,
        uint48 validAfter,
        uint48 validUntil
    ) internal view returns (PackedUserOperation memory op) {
        bytes32 keyId = mode == LEGACY ? bytes32(0) : account.derivedKeyId();
        op = Ops.make(address(account), nonce, RECIPIENT, value, "");
        op.callData = Ops.route(Management.EXECUTE, mode, keyId, 2, abi.encode(RECIPIENT, value, bytes("")));
        op.preVerificationGas = 100_000;
        op.accountGasLimits = bytes32(((mode == LEGACY ? uint256(500_000) : 3_500_000) << 128) | 250_000);
        string memory label = _name(account, name);
        string memory vectors = vm.readFile(VECTORS);
        Signature.Envelope memory env = Signature.Envelope(1, mode, keyId, 2, validAfter, validUntil, "", "");
        bytes32 digest = Signature.signingDigest(
            Management.domain(Management.EXECUTE), Phase4.CHAIN_ID, op.sender, address(ep), ep.getUserOpHash(op), env
        );
        if (mode != PQ) {
            string memory ecdsa = string.concat(label, "Ecdsa");
            assertEq(digest, bytes32(_field(vectors, ecdsa, "msg")));
            env.ecdsaSignature = _field(vectors, ecdsa, "sig");
        }
        if (mode != LEGACY) {
            string memory mldsa = string.concat(label, "Mldsa");
            assertEq(digest, bytes32(_field(vectors, mldsa, "msg")));
            env.mldsaSignature = _field(vectors, mldsa, "sig");
        }
        op.signature = abi.encode(env);
    }

    function _name(QuantumSafeAccount account, string memory name) internal view returns (string memory) {
        return string.concat(account == accountA ? "a" : "b", name);
    }

    function _field(string memory vectors, string memory name, string memory field)
        internal
        pure
        returns (bytes memory)
    {
        return Fixtures.hexField(vectors, string.concat(".", name, ".", field));
    }

    function _handle(PackedUserOperation memory op) internal {
        ep.handleOps(Ops.batch(op), payable(Phase4.OWNER));
    }

    function _fail(PackedUserOperation memory op, string memory reason) internal {
        _reject(op, abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, reason));
    }

    function _failAccount(PackedUserOperation memory op, bytes memory reason) internal {
        _reject(op, abi.encodeWithSelector(IEntryPoint.FailedOpWithRevert.selector, 0, "AA23 reverted", reason));
    }

    function _reject(PackedUserOperation memory op, bytes memory reason) private {
        uint256 nonce = ep.getNonce(op.sender, 0);
        uint256 transferred = RECIPIENT.balance;
        vm.expectRevert(reason);
        _handle(op);
        assertEq(ep.getNonce(op.sender, 0), nonce);
        assertEq(RECIPIENT.balance, transferred);
    }
}

contract Phase5PolicyCallback {
    Phase5ValidationTest private immutable test;

    constructor(address test_) {
        test = Phase5ValidationTest(test_);
    }

    receive() external payable {
        test.changeEpochForTest(msg.sender);
    }
}
