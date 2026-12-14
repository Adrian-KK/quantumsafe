// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test} from "forge-std/Test.sol";
import {Vm, VmSafe} from "forge-std/Vm.sol";
import {IEntryPoint} from "@account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {MLDSAKeyFactory, MLDSAKeys} from "mldsa-solidity/MLDSAKeyFactory.sol";
import {MLDSAVerifier} from "mldsa-solidity/MLDSAVerifier.sol";
import {ML_DSA_44} from "mldsa-solidity/IMLDSAVerifier.sol";
import {QuantumSafeAccount} from "../src/account/QuantumSafeAccount.sol";
import {StorageMode} from "../src/registry/AccountPolicy.sol";
import {KeyRegistryStorage as Registry} from "../src/registry/KeyRegistryStorage.sol";
import {MLDSAValidator} from "../src/validators/MLDSAValidator.sol";
import {EntryPointFixture} from "./helpers/EntryPointFixture.sol";
import {LegacyUserOp as Ops} from "./helpers/LegacyUserOp.sol";
import {MLDSAFixtures as Fixtures} from "./helpers/MLDSAFixtures.sol";
import {MLDSAPreparation as Prep} from "./helpers/MLDSAPreparation.sol";
import {Phase4Operations as Phase4} from "./helpers/Phase4Operations.sol";

contract Phase4ValidationAuditTest is Test {
    IEntryPoint private ep;
    MLDSAKeyFactory private factory;
    MLDSAValidator private validator;
    QuantumSafeAccount private account;
    Phase4.Proof private golden;
    bytes32 private pkHash;

    function setUp() public {
        ep = EntryPointFixture.mount();
        factory = new MLDSAKeyFactory();
        validator = new MLDSAValidator(address(factory));
        account = new QuantumSafeAccount(Phase4.OWNER, ep, StorageMode.A, Phase4.SALT, validator, 48 hours);
        string memory json = Fixtures.golden();
        golden = Phase4.Proof(
            Fixtures.hexField(json, ".publicKey"),
            bytes32(Fixtures.hexField(json, ".digest")),
            Fixtures.hexField(json, ".deterministicSignature")
        );
        pkHash = keccak256(golden.pk);
    }

    function testValidationOpcodeAndSlotScopesForExecuteAndRegister() public {
        PackedUserOperation memory ordinary = Ops.make(address(account), 0, address(0xBEEF), 0, "");
        ordinary.signature = Ops.sign(ep, ordinary, 0, 0);
        _auditValidation(ordinary, "operation 0");
        PackedUserOperation memory registration =
            Phase4.registerOp(ep, address(account), 0, 1, Phase4.payload(address(account), 0, golden));
        _auditValidation(registration, "operation 1");
    }

    function testReadyAdapterTouchesOnlyDeployedATAndNeverStorage() public {
        address a = Prep.prepareA(factory, golden.pk);
        address t = Prep.prepareT(factory, golden.pk);
        bytes32 digest = golden.digest;
        bytes memory signature = golden.signature;
        vm.cool(a);
        vm.cool(t);
        vm.record();
        vm.startStateDiffRecording();
        bool valid = validator.verifyRegistered(pkHash, digest, signature);
        uint256 used = vm.lastCallGas().gasTotalUsed;
        Vm.AccountAccess[] memory accesses = vm.stopAndReturnStateDiff();
        assertTrue(valid);
        _assertNoStorage(address(validator));
        _assertNoStorage(address(factory));
        _assertNoStorage(a);
        _assertNoStorage(t);
        uint256 probes;
        for (uint256 i; i < accesses.length; ++i) {
            Vm.AccountAccess memory access = accesses[i];
            if (access.accessor != address(validator)) continue;
            if (access.kind == VmSafe.AccountAccessKind.Resume) continue;
            assertTrue(
                access.kind == VmSafe.AccountAccessKind.Extcodesize
                    || access.kind == VmSafe.AccountAccessKind.Extcodehash
                    || access.kind == VmSafe.AccountAccessKind.Extcodecopy
            );
            assertTrue(access.account == a || access.account == t);
            assertTrue(access.initialized);
            ++probes;
        }
        assertEq(probes, 11);
        emit log_named_uint("adapter fast verification frame gas", used);
        emit log_named_uint("adapter ready derived-code accesses", probes);
    }

    function testAdapterCodeCopyStackAndMissingPrecomputationControl() public {
        (address a, address t) = MLDSAKeys.addressesOf(address(factory), ML_DSA_44, pkHash);
        Phase4.Proof memory vector = golden;
        // An impossible hint count rejects immediately after the full A/T load, keeping the opcode trace small.
        vector.signature[vector.signature.length - 1] = 0xff;
        MLDSAVerifier slow = new MLDSAVerifier(address(factory));
        bytes memory args = abi.encodeCall(validator.verifyRegistered, (pkHash, vector.digest, vector.signature));
        vm.startDebugTraceRecording();
        (bool accepted, bytes memory reason) = address(validator).staticcall(args);
        // The returned debugger data is large and its ABI decoding is outside the measured call.
        vm.pauseGasMetering();
        Vm.DebugStep[] memory missing = vm.stopAndReturnDebugTraceRecording();
        assertFalse(accepted);
        assertEq(reason, abi.encodeWithSelector(MLDSAValidator.InvalidPrecomputedData.selector, a));
        _assertSingleEmptyProbe(missing, address(validator), a);
        vm.resumeGasMetering();

        vm.startDebugTraceRecording();
        bool slowResult = slow.verify(ML_DSA_44, vector.pk, abi.encodePacked(vector.digest), vector.signature);
        vm.pauseGasMetering();
        Vm.DebugStep[] memory fallbackTrace = vm.stopAndReturnDebugTraceRecording();
        assertFalse(slowResult);
        _assertSingleEmptyProbe(fallbackTrace, address(slow), t);
        vm.resumeGasMetering();

        Prep.prepareA(factory, vector.pk);
        Prep.prepareT(factory, vector.pk);
        vm.startDebugTraceRecording();
        bool readyResult = validator.verifyRegistered(pkHash, vector.digest, vector.signature);
        vm.pauseGasMetering();
        Vm.DebugStep[] memory ready = vm.stopAndReturnDebugTraceRecording();
        assertFalse(readyResult);
        address[5] memory targets = [a, t, t, t, a];
        uint256[5] memory offsets = [uint256(0), 0, 1, 65, 1];
        uint256[5] memory sizes = [uint256(1), 1, 64, 3072, 12288];
        uint256 copies;
        for (uint256 i; i < ready.length; ++i) {
            Vm.DebugStep memory step = ready[i];
            if (step.contractAddr != address(validator)) continue;
            _assertNoEnvironmentOrWrites(step.opcode);
            assertNotEq(step.opcode, 0x54, "SLOAD");
            assertNotEq(step.opcode, 0x5a, "GAS");
            assertFalse(_isCall(step.opcode));
            if (step.opcode == 0x3c) {
                assertLt(copies, 5);
                assertEq(step.stack[0], uint256(uint160(targets[copies])));
                assertEq(step.stack[2], offsets[copies]);
                assertEq(step.stack[3], sizes[copies]);
                ++copies;
            }
        }
        assertEq(copies, 5);
        emit log_named_uint("adapter ready EXTCODECOPY stack assertions", copies);
        emit log_named_address("missing adapter preflight EXTCODESIZE", a);
        emit log_named_address("upstream slow-path EXTCODESIZE", t);
        vm.resumeGasMetering();
    }

    function testAdapterRevertsAfterSingleEmptyTProbeWithADeployed() public {
        address a = Prep.prepareA(factory, golden.pk);
        (, address t) = MLDSAKeys.addressesOf(address(factory), ML_DSA_44, pkHash);
        assertEq(a.code.length, 12289);
        assertEq(t.code.length, 0);
        bytes memory args = abi.encodeCall(validator.verifyRegistered, (pkHash, golden.digest, golden.signature));

        vm.startDebugTraceRecording();
        (bool accepted, bytes memory reason) = address(validator).staticcall(args);
        vm.pauseGasMetering();
        Vm.DebugStep[] memory steps = vm.stopAndReturnDebugTraceRecording();
        assertFalse(accepted);
        assertEq(reason, abi.encodeWithSelector(MLDSAValidator.InvalidPrecomputedData.selector, t));

        // The deployed A completes its size, hash and prefix checks before the sole empty-address probe at T.
        uint8[4] memory expectedOpcodes = [uint8(0x3b), 0x3f, 0x3c, 0x3b];
        address[4] memory expectedTargets = [a, a, a, t];
        uint256 probes;
        for (uint256 i; i < steps.length; ++i) {
            Vm.DebugStep memory step = steps[i];
            if (step.contractAddr != address(validator)) continue;
            _assertNoEnvironmentOrWrites(step.opcode);
            assertNotEq(step.opcode, 0x54, "SLOAD");
            assertFalse(_isCall(step.opcode));
            if (step.opcode == 0x3b || step.opcode == 0x3c || step.opcode == 0x3f) {
                assertLt(probes, expectedOpcodes.length);
                assertEq(step.opcode, expectedOpcodes[probes]);
                assertEq(step.stack[0], uint256(uint160(expectedTargets[probes])));
                ++probes;
            }
        }
        assertEq(probes, expectedOpcodes.length);
        vm.resumeGasMetering();
    }

    function _auditValidation(PackedUserOperation memory op, string memory label) private {
        bytes32 hash = ep.getUserOpHash(op);
        vm.record();
        vm.startDebugTraceRecording();
        vm.prank(address(ep));
        uint256 result = account.validateUserOp(op, hash, 0);
        uint256 used = vm.lastCallGas().gasTotalUsed;
        vm.pauseGasMetering();
        Vm.DebugStep[] memory steps = vm.stopAndReturnDebugTraceRecording();
        assertEq(result, 0);
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(account));
        bytes32 base = Registry.baseSlot(address(account));
        assertEq(writes.length, 0);
        assertEq(reads.length, 2);
        assertEq(reads[0], bytes32(uint256(base) + 1));
        assertEq(reads[1], base);
        uint256 calls;
        for (uint256 i; i < steps.length; ++i) {
            Vm.DebugStep memory step = steps[i];
            if (step.contractAddr != address(account)) continue;
            _assertNoEnvironmentOrWrites(step.opcode);
            assertTrue(step.opcode != 0x3b && step.opcode != 0x3c && step.opcode != 0x3f);
            if (step.opcode == 0x5a) assertTrue(_isCall(steps[i + 1].opcode));
            if (_isCall(step.opcode)) {
                assertEq(step.opcode, 0xfa, "only ECDSA STATICCALL");
                assertEq(step.stack[1], 1, "ECDSA precompile");
                ++calls;
            }
        }
        assertEq(calls, 1);
        emit log_named_uint(string.concat(label, " validation frame gas"), used);
        emit log_named_bytes32(string.concat(label, " S+0"), base);
        emit log_named_bytes32(string.concat(label, " S+1"), reads[0]);
        vm.resumeGasMetering();
    }

    function _assertSingleEmptyProbe(Vm.DebugStep[] memory steps, address verifier, address expected) private pure {
        uint256 probes;
        for (uint256 i; i < steps.length; ++i) {
            Vm.DebugStep memory step = steps[i];
            if (step.contractAddr != verifier) continue;
            assertTrue(step.opcode != 0x3c && step.opcode != 0x3f);
            if (step.opcode == 0x3b) {
                assertEq(step.stack[0], uint256(uint160(expected)));
                ++probes;
            }
        }
        assertEq(probes, 1);
    }

    function _assertNoStorage(address target) private {
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(target);
        assertEq(reads.length, 0);
        assertEq(writes.length, 0);
    }

    function _isCall(uint8 opcode) private pure returns (bool) {
        return opcode == 0xf1 || opcode == 0xf2 || opcode == 0xf4 || opcode == 0xfa;
    }

    function _assertNoEnvironmentOrWrites(uint8 opcode) private pure {
        assertFalse(
            opcode == 0x32 || opcode == 0x3a || (opcode >= 0x40 && opcode <= 0x45) || (opcode >= 0x48 && opcode <= 0x4b)
                || opcode == 0x55 || opcode == 0x5c || opcode == 0x5d || opcode == 0xf0 || opcode == 0xf5
                || opcode == 0xfe || opcode == 0xff
        );
    }
}
