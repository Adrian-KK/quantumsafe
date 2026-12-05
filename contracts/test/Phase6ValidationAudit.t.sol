// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {QuantumSafeAccount} from "../src/account/QuantumSafeAccount.sol";
import {SignatureEnvelopeCodec as Signature} from "../src/codec/SignatureEnvelopeCodec.sol";
import {KeyRegistryStorage as Registry} from "../src/registry/KeyRegistryStorage.sol";
import {LEGACY, HYBRID, PQ} from "../src/registry/AccountPolicy.sol";
import {Phase6Operations} from "./helpers/Phase6Operations.sol";

contract Phase6ValidationAuditTest is Phase6Operations {
    function setUp() public override {
        super.setUp();
        _prepareAll();
    }

    function testAuditLegacyModeA() public {
        _legacy(accountA);
    }

    function testAuditLegacyModeB() public {
        _legacy(accountB);
    }

    function testAuditHybridFirstHalfModeA() public {
        _hybridFirstHalf(accountA);
    }

    function testAuditHybridFirstHalfModeB() public {
        _hybridFirstHalf(accountB);
    }

    function testAuditHybridSecondHalfModeA() public {
        _hybridSecondHalf(accountA);
    }

    function testAuditHybridSecondHalfModeB() public {
        _hybridSecondHalf(accountB);
    }

    function testAuditPQModeA() public {
        _pq(accountA);
    }

    function testAuditPQModeB() public {
        _pq(accountB);
    }

    function _legacy(QuantumSafeAccount account) private {
        _audit(account, "legacyExecute", true, true);
        _audit(account, "legacyECDSARotate", true, false);
        _audit(account, "register", false, true);
        _audit(account, "legacyMLDSAGuardian", true, false);
        _audit(account, "legacyGuardian", false, true);
        _audit(account, "legacyToHybrid", true, false);
    }

    function _hybridFirstHalf(QuantumSafeAccount account) private {
        _runThrough(account, "legacyToHybrid");
        _audit(account, "hybridExecute", true, true);
        _audit(account, "hybridECDSAGuardian", true, false);
        _audit(account, "hybridECDSARotate", true, true);
        _audit(account, "hybridNewOwner", false, true);
        _audit(account, "hybridGuardian0", true, true);
        _audit(account, "hybridGuardian1", false, false);
    }

    function _hybridSecondHalf(QuantumSafeAccount account) private {
        _runThrough(account, "hybridGuardian1");
        _audit(account, "hybridGuardian2", false, true);
        _audit(account, "hybridMLDSARotate", true, true);
        _audit(account, "hybridNewKey", false, true);
        _audit(account, "hybridToPQ", true, false);
    }

    function _pq(QuantumSafeAccount account) private {
        _runThrough(account, "hybridToPQ");
        _audit(account, "pqExecute", true, true);
        _audit(account, "pqMLDSARotate", true, true);
        _audit(account, "pqNewKey", false, true);
        _audit(account, "pqGuardian", true, false);
    }

    function _audit(QuantumSafeAccount account, string memory label, bool opcodes, bool advance) private {
        this.auditCase(account, label, opcodes);
        if (advance) _run(account, label);
    }

    function auditCase(QuantumSafeAccount account, string calldata label, bool opcodes) external {
        PackedUserOperation memory op = _case(account, label);
        bytes32 hash = ep.getUserOpHash(op);
        Registry.State memory state = account.registryState();
        uint8 mode = state.mode;
        (address a, address t) = _keyData(state.publicKeyHash);
        string memory name = string.concat(account == accountA ? "A." : "B.", label);
        _cool(account, a, t);
        vm.record();
        vm.startStateDiffRecording();
        (uint256 result, uint256 validationGas) = _validate(account, op, hash);
        Vm.AccountAccess[] memory accesses = vm.stopAndReturnStateDiff();
        assertEq(result, 0, name);
        emit log_named_uint(string.concat(name, " validate"), validationGas);
        _slots(account, mode);
        _adapterAccesses(accesses, a, t, mode);

        uint256 checkpoint = vm.snapshotState();
        _cool(account, a, t);
        vm.coolSlot(address(account), bytes32(0));
        vm.cool(RECIPIENT);
        vm.prank(address(ep));
        account.executeUserOp(op, hash);
        emit log_named_uint(string.concat(name, " execute"), vm.lastCallGas().gasTotalUsed);
        assertTrue(vm.revertToStateAndDelete(checkpoint));
        if (opcodes) this.auditOpcodeTrace(account, op, hash, a, t, mode);
    }

    function _validate(QuantumSafeAccount account, PackedUserOperation memory op, bytes32 hash)
        private
        returns (uint256 result, uint256 gasUsed)
    {
        vm.prank(address(ep));
        result = account.validateUserOp(op, hash, 0);
        gasUsed = vm.lastCallGas().gasTotalUsed;
    }

    function _cool(QuantumSafeAccount account, address a, address t) private {
        vm.cool(address(account));
        vm.cool(address(validator));
        vm.cool(a);
        vm.cool(t);
        uint256 base = uint256(Registry.baseSlot(address(account)));
        for (uint256 i; i < 5; ++i) {
            vm.coolSlot(address(account), bytes32(base + i));
        }
    }

    function _slots(QuantumSafeAccount account, uint8 mode) private {
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(account));
        assertEq(writes.length, 0);
        uint256 base = uint256(Registry.baseSlot(address(account)));
        uint256 seen;
        for (uint256 i; i < reads.length; ++i) {
            uint256 slot = uint256(reads[i]);
            assertGe(slot, base);
            assertLt(slot, base + 5);
            seen |= uint256(1) << (slot - base);
        }
        assertEq(seen, mode == LEGACY ? 0x03 : mode == HYBRID ? 0x1f : 0x1e);
    }

    function _adapterAccesses(Vm.AccountAccess[] memory accesses, address a, address t, uint8 mode) private view {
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
            assertEq(access.storageAccesses.length, 0);
            ++probes;
        }
        assertEq(probes, mode == LEGACY ? 0 : 11);
    }

    // A separate frame releases the debugger's large step array after every audit.
    function auditOpcodeTrace(
        QuantumSafeAccount account,
        PackedUserOperation memory op,
        bytes32 hash,
        address a,
        address t,
        uint8 mode
    ) external {
        // Preserve the adapter's five code copies and bound debugger memory as in the Phase 5 audit.
        if (mode != LEGACY) {
            Signature.Envelope memory env = abi.decode(op.signature, (Signature.Envelope));
            env.mldsaSignature[2419] = 0xff;
            op.signature = abi.encode(env);
        }
        vm.startDebugTraceRecording();
        (uint256 status,) = _validate(account, op, hash);
        vm.pauseGasMetering();
        Vm.DebugStep[] memory steps = vm.stopAndReturnDebugTraceRecording();
        assertEq(status, mode == LEGACY ? 0 : Signature.SIG_VALIDATION_FAILED);
        uint256 ecdsa;
        uint256 mldsa;
        uint256 copies;
        address[5] memory targets = [a, t, t, t, a];
        uint256[5] memory offsets = [uint256(0), 0, 1, 65, 1];
        uint256[5] memory sizes = [uint256(1), 1, 64, 3072, 12288];
        for (uint256 i; i < steps.length; ++i) {
            Vm.DebugStep memory step = steps[i];
            if (step.contractAddr == address(account)) {
                _allowed(step.opcode);
                assertFalse(_extCode(step.opcode));
                if (step.opcode == 0x5a) assertEq(steps[i + 1].opcode, 0xfa);
                if (!_call(step.opcode)) continue;
                assertEq(step.opcode, 0xfa);
                if (step.stack[1] == 1) {
                    ++ecdsa;
                } else {
                    assertEq(step.stack[1], uint256(uint160(address(validator))));
                    ++mldsa;
                }
            } else if (step.contractAddr == address(validator)) {
                _allowed(step.opcode);
                assertFalse(_call(step.opcode) || step.opcode == 0x54 || step.opcode == 0x5a);
                if (_extCode(step.opcode)) {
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
        assertEq(ecdsa, mode == PQ ? 0 : 1);
        assertEq(mldsa, mode == LEGACY ? 0 : 1);
        assertEq(copies, mode == LEGACY ? 0 : 5);
        vm.resumeGasMetering();
    }

    function _allowed(uint8 opcode) private pure {
        assertFalse(
            opcode == 0x31 || opcode == 0x32 || opcode == 0x3a || (opcode >= 0x40 && opcode <= 0x45)
                || (opcode >= 0x47 && opcode <= 0x4b) || opcode == 0x55 || opcode == 0x5c || opcode == 0x5d
                || opcode == 0xa7 || opcode == 0xf0 || opcode == 0xf5 || opcode == 0xfe || opcode == 0xff
        );
    }

    function _extCode(uint8 opcode) private pure returns (bool) {
        return opcode == 0x3b || opcode == 0x3c || opcode == 0x3f;
    }

    function _call(uint8 opcode) private pure returns (bool) {
        return opcode == 0xf1 || opcode == 0xf2 || opcode == 0xf4 || opcode == 0xfa;
    }
}
