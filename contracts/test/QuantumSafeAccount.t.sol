// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {IEntryPoint} from "@account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {MLDSAKeyFactory} from "mldsa-solidity/MLDSAKeyFactory.sol";
import {AccountFactory} from "../src/account/AccountFactory.sol";
import {QuantumSafeAccount} from "../src/account/QuantumSafeAccount.sol";
import {CanonicalABI as ABI} from "../src/codec/CanonicalABI.sol";
import {ManagementCodec as Management} from "../src/codec/ManagementCodec.sol";
import {SignatureEnvelopeCodec as Signature} from "../src/codec/SignatureEnvelopeCodec.sol";
import {StorageMode} from "../src/registry/AccountPolicy.sol";
import {MLDSAValidator} from "../src/validators/MLDSAValidator.sol";
import {EntryPointFixture} from "./helpers/EntryPointFixture.sol";
import {AnvilTestKeys} from "./helpers/AnvilTestKeys.sol";
import {LegacyUserOp as Ops} from "./helpers/LegacyUserOp.sol";

contract ExecutionTarget {
    uint256 public total;

    function add(uint256 amount) external payable {
        total += amount;
    }

    function reject() external pure {
        revert("fixture rejects execution");
    }
}

// Isolated test double for an authorized execution frame. The real v0.7 also guards handleOps itself.
contract ExecutionGuardProbe {
    bytes4 public observed;

    function forward(QuantumSafeAccount account, PackedUserOperation calldata op) external {
        account.executeUserOp(op, bytes32(0));
    }

    function checkNestedFrame(QuantumSafeAccount account, PackedUserOperation calldata harmlessNestedCall) external {
        require(msg.sender == address(account), "account fixture only");
        try account.executeUserOp(harmlessNestedCall, bytes32(0)) {
            revert("nested execution accepted");
        } catch (bytes memory failure) {
            require(failure.length == 4, "expected a selector-only error");
            // forge-lint: disable-next-line(unsafe-typecast)
            observed = bytes4(failure);
        }
    }
}

contract QuantumSafeAccountTest is Test {
    IEntryPoint private ep;
    AccountFactory private factory;
    MLDSAValidator private validator;
    QuantumSafeAccount private account;
    ExecutionTarget private target;
    address private owner;
    address payable private beneficiary;

    bytes32 private constant USER_OP_EVENT =
        keccak256("UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)");

    function setUp() public {
        ep = EntryPointFixture.mount();
        validator = new MLDSAValidator(address(new MLDSAKeyFactory()));
        factory = new AccountFactory(ep, StorageMode.A, validator, 48 hours);
        // 仅测试密钥. Public Anvil default account #0 is the local fixture owner.
        owner = vm.addr(AnvilTestKeys.FIRST);
        account = factory.createAccount(owner, bytes32(0));
        target = new ExecutionTarget();
        beneficiary = payable(makeAddr("beneficiary"));
        vm.deal(address(account), 1 ether);
        vm.deal(address(this), 3 ether);
        vm.fee(1 gwei);
        vm.txGasPrice(2 gwei);
    }

    function testHandleOpsUsesExistingDepositAndExecutesValueCall() public {
        ep.depositTo{value: 1 ether}(address(account));
        PackedUserOperation memory op =
            Ops.make(address(account), 0, address(target), 0.1 ether, abi.encodeCall(ExecutionTarget.add, (7)));
        op.signature = Ops.sign(ep, op, 0, 0);
        vm.recordLogs();
        _handle(op);
        _assertUserOpEvent(op, true);
        assertEq(target.total(), 7);
        assertEq(address(target).balance, 0.1 ether);
        assertEq(address(account).balance, 0.9 ether);
        assertLt(ep.balanceOf(address(account)), 1 ether);
        assertGt(beneficiary.balance, 0);
        assertEq(ep.getNonce(address(account), 0), 1);
    }

    function testHandleOpsInitCodeAndMissingAccountFunds() public {
        bytes32 salt = keccak256("counterfactual salt");
        address predicted = factory.getAddress(owner, salt);
        assertEq(predicted.code.length, 0);
        assertEq(ep.balanceOf(predicted), 0);
        vm.deal(predicted, 1 ether);
        PackedUserOperation memory op =
            Ops.make(predicted, 0, address(target), 0, abi.encodeCall(ExecutionTarget.add, (9)));
        // Covers the 19,089 B Phase 9R code deposit and two-hop EIP-150 63/64 overhead, below Rundler's 5,000,000 cap.
        uint256 creationVerificationGas = 4_500_000;
        op.accountGasLimits = bytes32((creationVerificationGas << 128) | 250_000);
        op.initCode =
            bytes.concat(bytes20(address(factory)), abi.encodeCall(AccountFactory.createAccount, (owner, salt)));
        op.signature = Ops.sign(ep, op, 0, 0);
        vm.expectEmit(true, true, true, true, address(ep));
        emit IEntryPoint.AccountDeployed(ep.getUserOpHash(op), predicted, address(factory), address(0));
        vm.recordLogs();
        _handle(op);
        _assertUserOpEvent(op, true);
        assertGt(predicted.code.length, 0);
        assertEq(target.total(), 9);
        uint256 prefund = (creationVerificationGas + 250_000 + 50_000) * 2 gwei;
        assertEq(predicted.balance, 1 ether - prefund);
        assertEq(ep.balanceOf(predicted), prefund - beneficiary.balance);
        assertEq(ep.getNonce(predicted, 0), 1);
    }

    function testHandleOpsRejectsLengthsCompactVAndUnexpectedPQSignature() public {
        PackedUserOperation memory op = _signedOp(0, 0, 0);
        Signature.Envelope memory env = abi.decode(op.signature, (Signature.Envelope));
        op.signature = new bytes(2881);
        _expectAccountRevert(op, abi.encodeWithSelector(Signature.InvalidEnvelope.selector));
        op.signature = bytes.concat(abi.encode(env), new bytes(32));
        _expectAccountRevert(op, abi.encodeWithSelector(Signature.InvalidEnvelope.selector));
        bytes memory original = env.ecdsaSignature;
        env.ecdsaSignature = new bytes(64);
        op.signature = abi.encode(env);
        _expectAccountRevert(op, abi.encodeWithSelector(Signature.InvalidEnvelope.selector));
        env.ecdsaSignature = original;
        bytes1 originalV = original[64];
        env.ecdsaSignature[64] = hex"01";
        op.signature = abi.encode(env);
        _expectAccountRevert(op, abi.encodeWithSelector(Signature.InvalidEnvelope.selector));
        env.ecdsaSignature[64] = originalV;
        env.mldsaSignature = hex"01";
        op.signature = abi.encode(env);
        _expectAccountRevert(op, abi.encodeWithSelector(Signature.InvalidEnvelope.selector));
    }

    function testHandleOpsRejectsDirtyStaticWordsOffsetsOverlapPaddingAndTrailingBytes() public {
        PackedUserOperation memory op = _signedOp(0, 0, 0);
        _expectBadEnvelopeWord(op, 128, uint256(1) << 64);
        _expectBadEnvelopeWord(op, 224, 257);
        _expectBadEnvelopeWord(op, 256, 256);
        _expectBadEnvelopeWord(op, 288, type(uint256).max);
        _expectBadEnvelopeWord(op, 384, 1);
        op.signature = bytes.concat(op.signature, hex"00");
        _expectAccountRevert(op, abi.encodeWithSelector(Signature.InvalidEnvelope.selector));
    }

    function testHandleOpsRejectsHighSAndFailedRecoveryWithoutConsumingNonce() public {
        PackedUserOperation memory op = _signedOp(0, 10, 20);
        Signature.Envelope memory env = abi.decode(op.signature, (Signature.Envelope));
        bytes memory sig = env.ecdsaSignature;
        bytes32 r;
        uint256 s;
        assembly ("memory-safe") {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
        }
        uint256 order = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        env.ecdsaSignature = abi.encodePacked(r, order - s, uint8(55 - uint8(sig[64])));
        op.signature = abi.encode(env);
        _expectFailedOp(op, "AA24 signature error");
        env.ecdsaSignature = abi.encodePacked(bytes32(0), bytes32(0), uint8(27));
        op.signature = abi.encode(env);
        _expectFailedOp(op, "AA24 signature error");
    }

    function testHandleOpsRejectsWrongSelectorSelfCallAndEveryManagementOperation() public {
        PackedUserOperation memory op = _signedOp(0, 0, 0);
        op.callData = hex"00000000";
        _expectAccountRevert(op, abi.encodeWithSelector(Management.InvalidSelector.selector));
        bytes memory payload = abi.encode(address(account), 0, bytes(""));
        op.callData = Ops.route(0, 1, bytes32(0), 1, payload);
        _expectAccountRevert(op, abi.encodeWithSelector(QuantumSafeAccount.SelfCall.selector));
        op.callData = Ops.route(1, 1, bytes32(0), 1, bytes(""));
        _expectAccountRevert(op, abi.encodeWithSelector(ABI.NonCanonicalABI.selector));
        for (uint8 operation = 2; operation <= 4; ++operation) {
            op.callData = Ops.route(operation, 1, bytes32(0), 1, bytes(""));
            _expectAccountRevert(op, abi.encodeWithSelector(ABI.NonCanonicalABI.selector));
        }
        op.callData = Ops.route(6, 1, bytes32(0), 1, bytes(""));
        _expectAccountRevert(op, abi.encodeWithSelector(Management.UnknownOperation.selector, uint8(6)));
    }

    function testHandleOpsRejectsOldEpochWrongModeAndWrongKeyId() public {
        PackedUserOperation memory op = _signedOp(0, 0, 0);
        Signature.Envelope memory env = abi.decode(op.signature, (Signature.Envelope));
        env.policyEpoch = 0;
        op.signature = abi.encode(env);
        _expectAccountRevert(op, abi.encodeWithSelector(QuantumSafeAccount.PolicySnapshotMismatch.selector));

        env.policyEpoch = 1;
        env.mode = 2;
        env.keyId = keccak256("active PQ key");
        env.mldsaSignature = new bytes(2420);
        op.signature = abi.encode(env);
        _expectAccountRevert(op, abi.encodeWithSelector(QuantumSafeAccount.PolicySnapshotMismatch.selector));
        env.mode = 3;
        env.ecdsaSignature = bytes("");
        op.signature = abi.encode(env);
        _expectAccountRevert(op, abi.encodeWithSelector(QuantumSafeAccount.PolicySnapshotMismatch.selector));

        bytes memory payload = abi.encode(address(target), 0, bytes(""));
        op.callData = Ops.route(0, 2, bytes32(0), 1, payload);
        _expectAccountRevert(op, abi.encodeWithSelector(QuantumSafeAccount.PolicySnapshotMismatch.selector));
        op.callData = Ops.route(0, 1, bytes32(uint256(1)), 1, payload);
        _expectAccountRevert(op, abi.encodeWithSelector(QuantumSafeAccount.PolicySnapshotMismatch.selector));
        op.callData = Ops.route(0, 1, bytes32(0), 0, payload);
        _expectAccountRevert(op, abi.encodeWithSelector(QuantumSafeAccount.PolicySnapshotMismatch.selector));
    }

    function testLegacyActiveKeyIdRemainsZeroWithCandidateInRegistry() public {
        vm.store(address(account), bytes32(uint256(_policySlot()) + 1), keccak256("candidate"));
        _handle(_signedOp(0, 0, 0));
        assertEq(target.total(), 1);
        assertEq(ep.getNonce(address(account), 0), 1);
    }

    function testHandleOpsNonceSequenceAndJump() public {
        _expectFailedOp(_signedOp(1, 0, 0), "AA25 invalid account nonce");
        _handle(_signedOp(0, 0, 0));
        _expectFailedOp(_signedOp(0, 0, 0), "AA25 invalid account nonce");
        _handle(_signedOp(1, 0, 0));
        assertEq(ep.getNonce(address(account), 0), 2);
        assertEq(target.total(), 2);
    }

    function testHandleOpsTwoIndependentNonceKeysInSameBundle() public {
        uint256 keyPrefix = uint256(0xABCD) << 64;
        PackedUserOperation[] memory bundle = new PackedUserOperation[](2);
        bundle[0] = _signedOp(0, 0, 0);
        bundle[1] = _signedOp(keyPrefix, 0, 0);
        ep.handleOps(bundle, beneficiary);
        assertEq(ep.getNonce(address(account), 0), 1);
        assertEq(ep.getNonce(address(account), 0xABCD), keyPrefix + 1);
        assertEq(target.total(), 2);
    }

    function testHandleOpsExecutionRevertConsumesNonceAndChargesFee() public {
        uint256 deposit = 1 ether;
        ep.depositTo{value: deposit}(address(account));
        PackedUserOperation memory op =
            Ops.make(address(account), 0, address(target), 0, abi.encodeCall(ExecutionTarget.reject, ()));
        op.signature = Ops.sign(ep, op, 0, 0);
        vm.recordLogs();
        _handle(op);
        _assertUserOpEvent(op, false);
        assertEq(ep.getNonce(address(account), 0), 1);
        assertEq(ep.balanceOf(address(account)), deposit - beneficiary.balance);
        assertGt(beneficiary.balance, 0);
        assertEq(target.total(), 0);
    }

    function testHandleOpsChecksSnapshotAgainAfterFirstExecutionInSameBundle() public {
        // The test changes a fixture slot between executions without exposing a wallet policy writer.
        PackedUserOperation[] memory bundle = new PackedUserOperation[](2);
        bundle[0] = Ops.make(address(account), 0, address(this), 0, abi.encodeCall(this.setTestEpoch, ()));
        bundle[0].signature = Ops.sign(ep, bundle[0], 0, 0);
        bundle[1] = _signedOp(1, 0, 0);
        vm.expectEmit(true, true, false, true, address(ep));
        emit IEntryPoint.UserOperationRevertReason(
            ep.getUserOpHash(bundle[1]),
            address(account),
            1,
            abi.encodeWithSelector(QuantumSafeAccount.PolicySnapshotMismatch.selector)
        );
        ep.handleOps(bundle, beneficiary);
        assertEq(account.registryState().policyEpoch, 2);
        assertEq(target.total(), 0);
        assertEq(ep.getNonce(address(account), 0), 2);
    }

    function setTestEpoch() external {
        assertEq(msg.sender, address(account));
        vm.store(address(account), _policySlot(), bytes32(uint256(0x0201)));
    }

    function testHandleOpsReplayAcrossChainAccountAndEntryPoint() public {
        PackedUserOperation memory op = _signedOp(0, 0, 0);
        uint256 originalChain = block.chainid;
        vm.chainId(originalChain + 1);
        _expectFailedOp(op, "AA24 signature error");
        vm.chainId(originalChain);

        QuantumSafeAccount otherAccount = factory.createAccount(owner, keccak256("other account"));
        vm.deal(address(otherAccount), 1 ether);
        op.sender = address(otherAccount);
        _expectFailedOp(op, "AA24 signature error");
        op.sender = address(account);

        IEntryPoint alternate = IEntryPoint(EntryPointFixture.deployTemplate().template);
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(QuantumSafeAccount.OnlyEntryPoint.selector)
            )
        );
        alternate.handleOps(Ops.batch(op), beneficiary);
        assertEq(alternate.getNonce(address(account), 0), 0);

        // Keep userOpHash fixed to check the explicit D bindings independently of EntryPoint hashing.
        bytes32 hash = ep.getUserOpHash(op);
        op.signature = Ops.signFor(Ops.envelope(0, 0), address(otherAccount), address(ep), hash);
        _expectFailedOp(op, "AA24 signature error");
        op.signature = Ops.signFor(Ops.envelope(0, 0), address(account), address(alternate), hash);
        _expectFailedOp(op, "AA24 signature error");
    }

    function testHandleOpsTimeWindowZeroAndBothInclusiveEndpoints() public {
        vm.warp(50);
        _handle(_signedOp(0, 0, 0));
        _handle(_signedOp(1, 50, 100));
        vm.warp(75);
        _handle(_signedOp(2, 50, 100));
        vm.warp(100);
        _handle(_signedOp(3, 50, 100));
        _handle(_signedOp(4, 0, 100));
        _handle(_signedOp(5, 100, 0));
        assertEq(ep.getNonce(address(account), 0), 6);
        assertEq(target.total(), 6);
    }

    function testHandleOpsRejectsBeforeAfterAndReversedTimeWindow() public {
        vm.warp(50);
        _expectFailedOp(_signedOp(0, 51, 100), "AA22 expired or not due");
        _expectFailedOp(_signedOp(0, 0, 49), "AA22 expired or not due");
        _expectFailedOp(_signedOp(0, 51, 0), "AA22 expired or not due");
        _expectAccountRevert(_signedOp(0, 51, 50), abi.encodeWithSelector(Signature.InvalidEnvelope.selector));
    }

    function testOnlyEntryPointAndExecutionOnlyReentrancyGuard() public {
        PackedUserOperation memory op = _signedOp(0, 0, 0);
        vm.expectRevert(QuantumSafeAccount.OnlyEntryPoint.selector);
        account.validateUserOp(op, bytes32(0), 0);
        vm.expectRevert(QuantumSafeAccount.OnlyEntryPoint.selector);
        account.executeUserOp(op, bytes32(0));

        ExecutionGuardProbe probe = new ExecutionGuardProbe();
        QuantumSafeAccount isolated =
            new QuantumSafeAccount(owner, IEntryPoint(address(probe)), StorageMode.B, bytes32(0), validator, 48 hours);
        PackedUserOperation memory nested =
            Ops.make(address(isolated), 0, address(target), 0, abi.encodeCall(ExecutionTarget.add, (5)));
        PackedUserOperation memory outer = Ops.make(
            address(isolated),
            0,
            address(probe),
            0,
            abi.encodeCall(ExecutionGuardProbe.checkNestedFrame, (isolated, nested))
        );
        probe.forward(isolated, outer);
        assertEq(probe.observed(), ReentrancyGuard.ReentrancyGuardReentrantCall.selector);
        assertEq(target.total(), 0);
        probe.forward(isolated, nested);
        assertEq(target.total(), 5);
    }

    function testExecutionEntryChecksSelfCallAndUnsupportedOperation() public {
        ExecutionGuardProbe probe = new ExecutionGuardProbe();
        QuantumSafeAccount isolated =
            new QuantumSafeAccount(owner, IEntryPoint(address(probe)), StorageMode.B, bytes32(0), validator, 48 hours);
        PackedUserOperation memory op = Ops.make(address(isolated), 0, address(isolated), 0, bytes(""));
        vm.expectRevert(QuantumSafeAccount.SelfCall.selector);
        probe.forward(isolated, op);
        op.callData = Ops.route(3, 1, bytes32(0), 1, bytes(""));
        vm.expectRevert(ABI.NonCanonicalABI.selector);
        probe.forward(isolated, op);
        op.callData = Ops.route(6, 1, bytes32(0), 1, bytes(""));
        vm.expectRevert(abi.encodeWithSelector(Management.UnknownOperation.selector, uint8(6)));
        probe.forward(isolated, op);
    }

    function testValidationHasNoStorageWritesAndOnlyReadsRegistry() public {
        PackedUserOperation memory op = _signedOp(0, 10, 20);
        bytes32 hash = ep.getUserOpHash(op);
        bytes32 policySlot = _policySlot();
        vm.warp(100);
        vm.record();
        vm.prank(address(ep));
        uint256 result = account.validateUserOp(op, hash, 0);
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(account));
        assertEq(writes.length, 0);
        assertEq(reads.length, 2);
        assertEq(reads[0], policySlot);
        assertEq(reads[1], bytes32(uint256(policySlot) - 1));
        assertEq(result, (uint256(10) << 208) | (uint256(20) << 160));
        op.signature = Ops.signFor(Ops.envelope(10, 20), address(target), address(ep), hash);
        vm.prank(address(ep));
        assertEq(account.validateUserOp(op, hash, 0), result | 1);
    }

    function testFuzzHandleOpsIndependentNonceKey(uint192 key) public {
        uint256 nonce = uint256(key) << 64;
        _handle(_signedOp(nonce, 0, 0));
        assertEq(ep.getNonce(address(account), key), nonce + 1);
        assertEq(target.total(), 1);
    }

    function _signedOp(uint256 nonce, uint48 afterTime, uint48 untilTime)
        private
        view
        returns (PackedUserOperation memory op)
    {
        op = Ops.make(address(account), nonce, address(target), 0, abi.encodeCall(ExecutionTarget.add, (1)));
        op.signature = Ops.sign(ep, op, afterTime, untilTime);
    }

    function _handle(PackedUserOperation memory op) private {
        ep.handleOps(Ops.batch(op), beneficiary);
    }

    function _expectFailedOp(PackedUserOperation memory op, string memory reason) private {
        uint192 key = uint192(op.nonce >> 64);
        uint256 previous = ep.getNonce(op.sender, key);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, reason));
        _handle(op);
        assertEq(ep.getNonce(op.sender, key), previous);
    }

    function _expectAccountRevert(PackedUserOperation memory op, bytes memory reason) private {
        uint192 key = uint192(op.nonce >> 64);
        uint256 previous = ep.getNonce(op.sender, key);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOpWithRevert.selector, 0, "AA23 reverted", reason));
        _handle(op);
        assertEq(ep.getNonce(op.sender, key), previous);
    }

    function _expectBadEnvelopeWord(PackedUserOperation memory op, uint256 offset, uint256 replacement) private {
        bytes memory sig = op.signature;
        bytes32 previous;
        assembly ("memory-safe") {
            let pos := add(add(sig, 32), offset)
            previous := mload(pos)
            mstore(pos, replacement)
        }
        _expectAccountRevert(op, abi.encodeWithSelector(ABI.NonCanonicalABI.selector));
        assembly ("memory-safe") {
            mstore(add(add(sig, 32), offset), previous)
        }
    }

    function _assertUserOpEvent(PackedUserOperation memory op, bool success) private {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bytes32 hash = ep.getUserOpHash(op);
        for (uint256 i; i < logs.length; ++i) {
            Vm.Log memory entry = logs[i];
            if (entry.emitter != address(ep) || entry.topics[0] != USER_OP_EVENT) continue;
            assertEq(entry.topics[1], hash);
            assertEq(entry.topics[2], bytes32(uint256(uint160(op.sender))));
            (uint256 nonce, bool actualResult, uint256 actualGasCost, uint256 actualGasUsed) =
                abi.decode(entry.data, (uint256, bool, uint256, uint256));
            assertEq(nonce, op.nonce);
            assertEq(actualResult, success);
            assertGt(actualGasCost, 0);
            assertGt(actualGasUsed, 0);
            return;
        }
        fail("missing UserOperationEvent");
    }

    function _policySlot() private view returns (bytes32) {
        return bytes32(uint256(keccak256(abi.encode(address(account), keccak256("QuantumSafe.KeyRegistry.v1")))) + 1);
    }
}
