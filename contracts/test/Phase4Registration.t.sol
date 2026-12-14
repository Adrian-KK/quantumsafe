// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {IEntryPoint} from "@account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {MLDSAKeyFactory, MLDSAKeys} from "mldsa-solidity/MLDSAKeyFactory.sol";
import {ML_DSA_44} from "mldsa-solidity/IMLDSAVerifier.sol";
import {AccountFactory} from "../src/account/AccountFactory.sol";
import {QuantumSafeAccount} from "../src/account/QuantumSafeAccount.sol";
import {CanonicalABI as ABI} from "../src/codec/CanonicalABI.sol";
import {ManagementCodec as Management} from "../src/codec/ManagementCodec.sol";
import {StorageMode} from "../src/registry/AccountPolicy.sol";
import {KeyRegistryStorage as Registry} from "../src/registry/KeyRegistryStorage.sol";
import {MLDSAValidator} from "../src/validators/MLDSAValidator.sol";
import {EntryPointFixture} from "./helpers/EntryPointFixture.sol";
import {LegacyUserOp as Ops} from "./helpers/LegacyUserOp.sol";
import {MLDSAPreparation as Prep} from "./helpers/MLDSAPreparation.sol";
import {Phase4Operations as Phase4} from "./helpers/Phase4Operations.sol";

contract Phase4RegistrationTest is Test {
    IEntryPoint private ep;
    MLDSAKeyFactory private keyFactory;
    QuantumSafeAccount private accountA;
    QuantumSafeAccount private accountB;

    address private constant RECIPIENT = address(0xBEEF);

    function setUp() public {
        vm.chainId(Phase4.CHAIN_ID);
        ep = EntryPointFixture.mount();
        // The same public test sender and CREATE nonces are used by the Anvil replay.
        vm.startBroadcast(Phase4.OWNER);
        keyFactory = new MLDSAKeyFactory();
        MLDSAValidator validator = new MLDSAValidator(address(keyFactory));
        AccountFactory factoryA = new AccountFactory(ep, StorageMode.A, validator, 48 hours);
        AccountFactory factoryB = new AccountFactory(ep, StorageMode.B, validator, 48 hours);
        vm.stopBroadcast();
        assertEq(address(keyFactory), vm.computeCreateAddress(Phase4.OWNER, 0));
        assertEq(address(factoryA), vm.computeCreateAddress(Phase4.OWNER, 2));
        assertEq(address(factoryB), vm.computeCreateAddress(Phase4.OWNER, 3));
        accountA = factoryA.createAccount(Phase4.OWNER, Phase4.SALT);
        accountB = factoryB.createAccount(Phase4.OWNER, Phase4.SALT);
        vm.deal(address(this), 2 ether);
        ep.depositTo{value: 1 ether}(address(accountA));
        ep.depositTo{value: 1 ether}(address(accountB));
        vm.deal(address(accountA), 1 ether);
        vm.deal(address(accountB), 1 ether);
        vm.fee(1 gwei);
        vm.txGasPrice(2 gwei);
    }

    function testModeAFirstRegistrationLegacyAndReplacement() public {
        _lifecycle(accountA, Phase4.proof("aFirst"), Phase4.proof("aReplacement"), StorageMode.A);
    }

    function testModeBFirstRegistrationLegacyAndReplacement() public {
        _lifecycle(accountB, Phase4.proof("bFirst"), Phase4.proof("bReplacement"), StorageMode.B);
    }

    function testExternallyTamperedPoPIsAA24AndPreservesNonce() public {
        Phase4.Proof memory proof = Phase4.proof("aFirst");
        _prepare(proof.pk);
        Management.RegisterPayload memory p = Phase4.payload(address(accountA), 0, proof);
        PackedUserOperation memory op = Phase4.registerOp(ep, address(accountA), 0, 1, p);
        bytes32 originalHash = ep.getUserOpHash(op);
        p.newKeyPoP[0] ^= 0x01;
        op.callData = Ops.route(1, 1, bytes32(0), 1, Phase4.encode(p));
        assertNotEq(ep.getUserOpHash(op), originalHash);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        ep.handleOps(Ops.batch(op), payable(Phase4.OWNER));
        assertEq(ep.getNonce(address(accountA), 0), 0);
        _assertEmpty(accountA);
    }

    function testAuthorizedWrongPoPConsumesNonceButLeavesEverySlotUnchanged() public {
        Phase4.Proof memory proof = Phase4.proof("aFirst");
        _prepare(proof.pk);
        Management.RegisterPayload memory p = Phase4.payload(address(accountA), 0, proof);
        p.newKeyPoP[0] ^= 0x01;
        _executionFailure(
            accountA,
            Phase4.registerOp(ep, address(accountA), 0, 1, p),
            abi.encodeWithSelector(QuantumSafeAccount.InvalidProofOfPossession.selector)
        );
        _assertEmpty(accountA);
    }

    function testSameBundleOldLegacyOperationFailsDuringExecution() public {
        Phase4.Proof memory proof = Phase4.proof("aFirst");
        _prepare(proof.pk);
        PackedUserOperation[] memory bundle = new PackedUserOperation[](2);
        bundle[0] = Phase4.registerOp(ep, address(accountA), 0, 1, Phase4.payload(address(accountA), 0, proof));
        bundle[1] = _execution(accountA, 1, 1, bytes32(0));
        uint256 beforeBalance = RECIPIENT.balance;
        vm.recordLogs();
        ep.handleOps(bundle, payable(Phase4.OWNER));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        _assertOutcome(logs, bundle[0], true, "");
        _assertOutcome(
            logs, bundle[1], false, abi.encodeWithSelector(QuantumSafeAccount.PolicySnapshotMismatch.selector)
        );
        assertEq(RECIPIENT.balance, beforeBalance);
        assertEq(ep.getNonce(address(accountA), 0), 2);
        _assertSlots(accountA, proof.pk, StorageMode.A, 1, 2);
    }

    function testMissingBothOnlyTAndOnlyAPrecomputationsAreExecutionFailures() public {
        Phase4.Proof memory proof = Phase4.proof("aFirst");
        Management.RegisterPayload memory p = Phase4.payload(address(accountA), 0, proof);
        (address a, address t) = MLDSAKeys.addressesOf(address(keyFactory), ML_DSA_44, p.newKeyHash);
        _executionFailure(
            accountA,
            Phase4.registerOp(ep, address(accountA), 0, 1, p),
            abi.encodeWithSelector(MLDSAValidator.InvalidPrecomputedData.selector, a)
        );
        Prep.prepareT(keyFactory, proof.pk);
        _executionFailure(
            accountA,
            Phase4.registerOp(ep, address(accountA), 1, 1, p),
            abi.encodeWithSelector(MLDSAValidator.InvalidPrecomputedData.selector, a)
        );
        Prep.prepareA(keyFactory, proof.pk);
        vm.etch(t, "");
        _executionFailure(
            accountA,
            Phase4.registerOp(ep, address(accountA), 2, 1, p),
            abi.encodeWithSelector(MLDSAValidator.InvalidPrecomputedData.selector, t)
        );
        _assertEmpty(accountA);
    }

    function testFuzzRejectsRegisterCanonicalAbiMutation(uint8 mutation) public {
        Management.RegisterPayload memory p = Phase4.payload(address(accountA), 0, Phase4.proof("aFirst"));
        bytes memory encoded = Phase4.encode(p);
        bytes4 expected = ABI.NonCanonicalABI.selector;
        uint8 kind = mutation % 6;
        if (kind == 0) _replaceWord(encoded, 32, 1 << 64);
        if (kind == 1) {
            _replaceWord(encoded, 64, 0x0102);
            expected = Management.InvalidManagementPayload.selector;
        }
        if (kind == 2) _replaceWord(encoded, 128, 224);
        if (kind == 3) encoded[encoded.length - 1] = 0x01;
        if (kind == 4) encoded = bytes.concat(encoded, hex"00");
        if (kind == 5) _replaceWord(encoded, 160, 192);
        PackedUserOperation memory op = Ops.make(address(accountA), 0, RECIPIENT, 0, "");
        op.callData = Ops.route(1, 1, bytes32(0), 1, encoded);
        op.signature = Phase4.sign(ep, op, 1, 1);
        _validationFailure(op, expected);
    }

    function testFuzzRejectsRegisterFieldMismatch(uint8 mutation, uint64 version, bytes32 delta) public {
        Management.RegisterPayload memory p = Phase4.payload(address(accountA), 0, Phase4.proof("aFirst"));
        bytes4 expected;
        if (mutation % 3 == 0) {
            p.candidateKeyId ^= delta == bytes32(0) ? bytes32(uint256(1)) : delta;
            expected = QuantumSafeAccount.InvalidCandidateKeyId.selector;
        } else if (mutation % 3 == 1) {
            p.newKeyHash ^= delta == bytes32(0) ? bytes32(uint256(1)) : delta;
            expected = QuantumSafeAccount.InvalidPublicKeyHash.selector;
        } else {
            p.expectedCandidateVersion = version == 0 ? 1 : version;
            expected = QuantumSafeAccount.CandidateVersionMismatch.selector;
        }
        _executionFailure(accountA, Phase4.registerOp(ep, address(accountA), 0, 1, p), abi.encodeWithSelector(expected));
        _assertEmpty(accountA);
    }

    function decodePoP(bytes calldata route, address account) external view returns (bytes32) {
        (Management.Header memory header, bytes calldata payload) = Management.decodeHeader(route);
        return Management.managementPopDigest(header, payload, block.chainid, account);
    }

    function _lifecycle(
        QuantumSafeAccount account,
        Phase4.Proof memory first,
        Phase4.Proof memory second,
        StorageMode mode
    ) private {
        _prepare(first.pk);
        _prepare(second.pk);
        _register(account, first, 0, 1);
        _assertSlots(account, first.pk, mode, 1, 2);

        _validationFailure(_execution(account, 1, 1, bytes32(0)), QuantumSafeAccount.PolicySnapshotMismatch.selector);
        _validationFailure(
            _execution(account, 1, 2, account.derivedKeyId()), QuantumSafeAccount.PolicySnapshotMismatch.selector
        );
        PackedUserOperation memory op = _execution(account, 1, 2, bytes32(0));
        uint256 beforeBalance = RECIPIENT.balance;
        vm.recordLogs();
        ep.handleOps(Ops.batch(op), payable(Phase4.OWNER));
        _assertOutcome(vm.getRecordedLogs(), op, true, "");
        assertEq(RECIPIENT.balance, beforeBalance + 1);

        Management.RegisterPayload memory stale = Phase4.payload(address(account), 0, second);
        _executionFailure(
            account,
            Phase4.registerOp(ep, address(account), 2, 2, stale),
            abi.encodeWithSelector(QuantumSafeAccount.CandidateVersionMismatch.selector)
        );
        Management.RegisterPayload memory same = Phase4.payload(address(account), 1, first);
        _executionFailure(
            account,
            Phase4.registerOp(ep, address(account), 3, 2, same),
            abi.encodeWithSelector(QuantumSafeAccount.CandidateKeyUnchanged.selector)
        );
        _assertSlots(account, first.pk, mode, 1, 2);
        _register(account, second, 1, 2);
        _assertSlots(account, second.pk, mode, 2, 3);
        assertEq(ep.getNonce(address(account), 0), 5);
    }

    function _register(QuantumSafeAccount account, Phase4.Proof memory proof, uint64 version, uint64 epoch) private {
        address sender = address(account);
        Management.RegisterPayload memory p = Phase4.payload(sender, version, proof);
        PackedUserOperation memory op = Phase4.registerOp(ep, sender, ep.getNonce(sender, 0), epoch, p);
        assertEq(this.decodePoP(op.callData, sender), proof.digest);
        (address a, address t) = MLDSAKeys.addressesOf(address(keyFactory), ML_DSA_44, p.newKeyHash);
        vm.recordLogs();
        vm.expectEmit(true, true, false, true, sender);
        emit QuantumSafeAccount.PQKeyRegistered(
            p.candidateKeyId, p.newKeyHash, version + 1, epoch + 1, version != 0, a.codehash, t.codehash
        );
        ep.handleOps(Ops.batch(op), payable(Phase4.OWNER));
        _assertOutcome(vm.getRecordedLogs(), op, true, "");
    }

    function _assertSlots(QuantumSafeAccount account, bytes memory pk, StorageMode mode, uint64 version, uint64 epoch)
        private
        view
    {
        address sender = address(account);
        uint256 base = uint256(Registry.baseSlot(sender));
        bytes32 pkHash = keccak256(pk);
        (address a, address t) = MLDSAKeys.addressesOf(address(keyFactory), ML_DSA_44, pkHash);
        assertEq(vm.load(sender, bytes32(base)), bytes32(uint256(uint160(Phase4.OWNER))));
        assertEq(vm.load(sender, bytes32(base + 1)), bytes32((uint256(epoch) << 8) | 1));
        assertEq(vm.load(sender, bytes32(base + 2)), account.derivedKeyId());
        assertEq(vm.load(sender, bytes32(base + 3)), pkHash);
        assertEq(vm.load(sender, bytes32(base + 4)), bytes32(uint256(version) | (1 << 72)));
        for (uint256 i; i < 41; ++i) {
            bytes32 word;
            if (mode == StorageMode.A) {
                assembly ("memory-safe") { word := mload(add(add(pk, 32), mul(i, 32))) }
            }
            assertEq(vm.load(sender, bytes32(base + 5 + i)), word);
        }
        assertEq(vm.load(sender, bytes32(base + 46)), a.codehash);
        assertEq(vm.load(sender, bytes32(base + 47)), t.codehash);
        assertEq(account.publicKeyCopy(), mode == StorageMode.A ? pk : bytes(""));
        Registry.State memory state = account.registryState();
        assertEq(state.paramSet, 0);
        assertTrue(state.ready);
    }

    function _assertEmpty(QuantumSafeAccount account) private view {
        address sender = address(account);
        uint256 base = uint256(Registry.baseSlot(sender));
        assertEq(vm.load(sender, bytes32(base)), bytes32(uint256(uint160(Phase4.OWNER))));
        assertEq(vm.load(sender, bytes32(base + 1)), bytes32(uint256(0x101)));
        for (uint256 i = 2; i < 48; ++i) {
            assertEq(vm.load(sender, bytes32(base + i)), bytes32(0));
        }
    }

    function _prepare(bytes memory pk) private {
        Prep.prepareA(keyFactory, pk);
        Prep.prepareT(keyFactory, pk);
    }

    function _execution(QuantumSafeAccount account, uint256 nonce, uint64 epoch, bytes32 activeId)
        private
        view
        returns (PackedUserOperation memory op)
    {
        op = Ops.make(address(account), nonce, RECIPIENT, 1, "");
        op.callData = Ops.route(0, 1, activeId, epoch, abi.encode(RECIPIENT, 1, bytes("")));
        op.signature = Phase4.sign(ep, op, 0, epoch);
    }

    function _validationFailure(PackedUserOperation memory op, bytes4 reason) private {
        uint256 nonce = ep.getNonce(op.sender, 0);
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector, 0, "AA23 reverted", abi.encodeWithSelector(reason)
            )
        );
        ep.handleOps(Ops.batch(op), payable(Phase4.OWNER));
        assertEq(ep.getNonce(op.sender, 0), nonce);
    }

    function _executionFailure(QuantumSafeAccount account, PackedUserOperation memory op, bytes memory reason) private {
        vm.recordLogs();
        ep.handleOps(Ops.batch(op), payable(Phase4.OWNER));
        _assertOutcome(vm.getRecordedLogs(), op, false, reason);
        assertEq(ep.getNonce(address(account), 0), op.nonce + 1);
    }

    function _assertOutcome(Vm.Log[] memory logs, PackedUserOperation memory op, bool success, bytes memory reason)
        private
        view
    {
        bytes32 hash = ep.getUserOpHash(op);
        uint256 outcomes;
        uint256 failures;
        for (uint256 i; i < logs.length; ++i) {
            Vm.Log memory entry = logs[i];
            if (entry.emitter != address(ep) || entry.topics.length < 2 || entry.topics[1] != hash) continue;
            if (entry.topics[0] == IEntryPoint.UserOperationEvent.selector) {
                (uint256 nonce, bool actual,,) = abi.decode(entry.data, (uint256, bool, uint256, uint256));
                assertEq(nonce, op.nonce);
                assertEq(actual, success);
                ++outcomes;
            }
            if (entry.topics[0] == IEntryPoint.UserOperationRevertReason.selector) {
                (uint256 nonce, bytes memory actual) = abi.decode(entry.data, (uint256, bytes));
                assertEq(nonce, op.nonce);
                assertEq(actual, reason);
                ++failures;
            }
        }
        assertEq(outcomes, 1);
        assertEq(failures, success ? 0 : 1);
    }

    function _replaceWord(bytes memory payload, uint256 offset, uint256 word) private pure {
        assembly ("memory-safe") { mstore(add(add(payload, 32), offset), word) }
    }
}
