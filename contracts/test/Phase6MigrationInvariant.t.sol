// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

// Spec §7.1: migration depends on the ECDSA key remaining uncompromised until handoff.
// Spec §10.3: exercise the policy state machine with a test double at the ML-DSA boundary.
import {Test} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {IEntryPoint} from "@account-abstraction/interfaces/IEntryPoint.sol";
import {QuantumSafeAccount as QSAccount} from "../src/account/QuantumSafeAccount.sol";
import {KeyRegistryStorage as Registry} from "../src/registry/KeyRegistryStorage.sol";
import {GuardianStorage as Guardians} from "../src/registry/GuardianStorage.sol";
import {SignatureEnvelopeCodec as Signature} from "../src/codec/SignatureEnvelopeCodec.sol";
import {ManagementCodec as Management} from "../src/codec/ManagementCodec.sol";
import {StorageMode, LEGACY, HYBRID, PQ} from "../src/registry/AccountPolicy.sol";
import {IRecoveryManager as Recovery} from "../src/recovery/IRecoveryManager.sol";
import {LegacyUserOp as Ops} from "./helpers/LegacyUserOp.sol";
import {MockMLDSAValidator} from "./helpers/MockMLDSAValidator.sol";

contract Phase6PolicyHandler is Test {
    address private constant ENTRY_POINT = address(0x1007);
    address private constant TARGET = address(0xBEEF);
    uint256 private constant FIRST_OWNER = 1;
    uint256 private owner = FIRST_OWNER;
    uint256 private operationNumber;
    QSAccount public immutable account;
    uint64 public acceptedPolicyChanges;
    uint64 public acceptedKeyChanges;
    uint64 public acceptedGuardianChanges;

    constructor(MockMLDSAValidator validator) {
        account = new QSAccount(
            vm.addr(FIRST_OWNER), IEntryPoint(ENTRY_POINT), StorageMode.A, bytes32(uint256(7)), validator, 48 hours
        );
        vm.deal(address(account), 1 ether);
    }

    function step(uint8 move, uint256 salt) external {
        uint8 action = move % 12;
        Registry.State memory beforeState = account.registryState();
        if (action < 5) {
            _advance(beforeState);
        } else if (action == 5) {
            _rotate(beforeState, salt, false);
        } else if (action == 6) {
            _rotate(beforeState, salt, true);
        } else if (action == 7) {
            _execute(beforeState, action);
        } else if (action == 8) {
            _execute(beforeState, action);
        } else if (action == 9) {
            _execute(beforeState, action);
        } else if (action == 10) {
            _guardian(beforeState, uint8(salt % 3), salt, true);
        } else {
            _checkDirectAccess(beforeState);
        }
    }

    function _advance(Registry.State memory state) private {
        if (state.mode == LEGACY) {
            if (state.ready) _migrate(state);
            else _register(state);
        } else if (state.mode == HYBRID) {
            for (uint8 i; i < 3; ++i) {
                if (!account.guardianState(i).configured) {
                    _guardian(state, i, uint256(state.policyEpoch), false);
                    return;
                }
            }
            _migrate(state);
        } else {
            _guardian(state, uint8(state.policyEpoch % 3), uint256(state.policyEpoch), false);
        }
    }

    function _register(Registry.State memory state) private {
        bytes memory key = _material(bytes32("main"), state.policyEpoch);
        bytes32 hash = keccak256(key);
        bytes32 id = account.derivedKeyId();
        bytes memory proof = _mockSig(hash, _pop("QuantumSafe.Register.v1.PoP", state, hash, id, state.keyVersion));
        bytes memory payload = abi.encode(id, state.keyVersion, uint16(0x101), hash, key, proof);
        _apply(state, Management.REGISTER, payload, true, true, false);
    }

    function _migrate(Registry.State memory state) private {
        bytes memory proof = "";
        if (state.mode == LEGACY) {
            proof = _mockSig(
                state.publicKeyHash,
                _pop("QuantumSafe.Migrate.v1.PoP", state, state.publicKeyHash, state.keyId, state.keyVersion)
            );
        }
        bytes memory payload = abi.encode(
            state.mode,
            state.mode + 1,
            state.keyId,
            state.keyVersion,
            state.publicKeyHash,
            account.guardianSetVersion(),
            proof
        );
        _apply(state, Management.MIGRATE, payload, true, false, false);
    }

    function _rotate(Registry.State memory state, uint256 salt, bool badProof) private {
        if (state.mode == LEGACY || (state.mode == HYBRID && salt % 2 == 0)) {
            uint256 replacement = owner == FIRST_OWNER ? 2 : FIRST_OWNER;
            bytes memory key = abi.encodePacked(vm.addr(replacement));
            bytes32 hash = keccak256(key);
            bytes32 digest = _pop("QuantumSafe.Rotate.v1.PoP", state, hash, 0, state.keyVersion);
            bytes memory proof = _ecdsa(badProof ? 3 : replacement, digest);
            bytes memory payload = abi.encode(
                uint8(1), keccak256(abi.encodePacked(state.ecdsaSigner)), state.keyVersion, uint16(1), hash, key, proof
            );
            _apply(state, Management.ROTATE, payload, !badProof, false, false);
            if (!badProof) owner = replacement;
        } else {
            bytes memory key = _material(bytes32("rotation"), uint256(keccak256(abi.encode(salt, state.policyEpoch))));
            bytes32 hash = keccak256(key);
            bytes memory proof =
                _mockSig(hash, _pop("QuantumSafe.Rotate.v1.PoP", state, hash, state.keyId, state.keyVersion));
            if (badProof) proof[0] ^= 0x01;
            bytes memory payload =
                abi.encode(uint8(2), state.publicKeyHash, state.keyVersion, uint16(0x101), hash, key, proof);
            _apply(state, Management.ROTATE, payload, !badProof, true, false);
        }
    }

    function _guardian(Registry.State memory state, uint8 index, uint256 salt, bool badProof) private {
        bytes memory key = _material(bytes32(uint256(index) + 32), salt);
        bytes32 hash = keccak256(key);
        uint64 version = account.guardianSetVersion();
        bytes memory proof =
            _mockSig(hash, _pop("QuantumSafe.GuardianConfig.v1.PoP", state, hash, bytes32(uint256(index)), version));
        if (badProof) proof[0] ^= 0x01;
        bytes memory payload = abi.encode(version, index, uint16(0x101), hash, key, proof);
        _apply(state, Management.GUARDIAN_CONFIG, payload, !badProof, false, true);
    }

    function _execute(Registry.State memory state, uint8 action) private {
        bool stale = action == 9;
        bool invalid = action == 8;
        uint64 epoch = stale ? state.policyEpoch - 1 : state.policyEpoch;
        PackedUserOperation memory op = _op(state, Management.EXECUTE, abi.encode(TARGET, uint256(1), bytes("")), epoch);
        if (invalid) {
            Signature.Envelope memory env = abi.decode(op.signature, (Signature.Envelope));
            if (state.mode == PQ) env.mldsaSignature = "";
            else env.ecdsaSignature = _ecdsa(3, _digest(Management.EXECUTE, op, env));
            op.signature = abi.encode(env);
        }
        bytes32 beforeHash = _stateHash();
        uint256 targetBefore = TARGET.balance;
        bool accepted = _submit(op);
        assertEq(accepted, !invalid && !stale);
        if (accepted) {
            assertEq(TARGET.balance, targetBefore + 1);
            assertEq(abi.encode(account.registryState()), abi.encode(state));
        } else {
            assertEq(_stateHash(), beforeHash);
        }
    }

    function _apply(
        Registry.State memory beforeState,
        uint8 operation,
        bytes memory payload,
        bool expected,
        bool keyChange,
        bool guardianChange
    ) private {
        uint64 guardianBefore = account.guardianSetVersion();
        bytes32 beforeHash = _stateHash();
        PackedUserOperation memory op = _op(beforeState, operation, payload, beforeState.policyEpoch);
        assertEq(_submit(op), expected);
        if (!expected) {
            assertEq(_stateHash(), beforeHash);
            return;
        }
        Registry.State memory afterState = account.registryState();
        uint8 expectedMode = beforeState.mode + (operation == Management.MIGRATE ? 1 : 0);
        assertEq(afterState.mode, expectedMode);
        assertEq(afterState.policyEpoch, beforeState.policyEpoch + 1);
        assertEq(afterState.keyVersion, beforeState.keyVersion + (keyChange ? 1 : 0));
        assertEq(account.guardianSetVersion(), guardianBefore + (guardianChange ? 1 : 0));
        ++acceptedPolicyChanges;
        if (keyChange) ++acceptedKeyChanges;
        if (guardianChange) ++acceptedGuardianChanges;
        if (afterState.mode == PQ) assertEq(afterState.ecdsaSigner, address(0));
        assertFalse(_submit(op), "Stale authorization accepted after a policy change");
    }

    function _checkDirectAccess(Registry.State memory state) private {
        PackedUserOperation memory op =
            _op(state, Management.EXECUTE, abi.encode(TARGET, uint256(1), bytes("")), state.policyEpoch);
        bytes32 beforeHash = _stateHash();
        bytes32 hash = keccak256(abi.encode(op.nonce, op.callData));
        vm.expectRevert(QSAccount.OnlyEntryPoint.selector);
        account.validateUserOp(op, hash, 0);
        vm.expectRevert(QSAccount.OnlyEntryPoint.selector);
        account.executeUserOp(op, hash);
        Recovery.RecoveryRequest memory request;
        request.mode = state.mode;
        vm.expectRevert(Recovery.InvalidRecoveryVersion.selector);
        account.approvePQRecovery(request, 0, "");
        vm.expectRevert(Recovery.InvalidRecoveryVersion.selector);
        account.finalizePQRecovery(request, "", "");
        assertEq(_stateHash(), beforeHash);
    }

    function _op(Registry.State memory state, uint8 operation, bytes memory payload, uint64 epoch)
        private
        returns (PackedUserOperation memory op)
    {
        bytes32 id = state.mode == LEGACY ? bytes32(0) : state.keyId;
        op = Ops.make(address(account), operationNumber++, TARGET, 0, "");
        op.callData = Ops.route(operation, state.mode, id, epoch, payload);
        Signature.Envelope memory env = Signature.Envelope(1, state.mode, id, epoch, 0, 0, "", "");
        bytes32 digest = _digest(operation, op, env);
        if (state.mode != PQ) env.ecdsaSignature = _ecdsa(owner, digest);
        if (state.mode != LEGACY) env.mldsaSignature = _mockSig(state.publicKeyHash, digest);
        op.signature = abi.encode(env);
    }

    function _submit(PackedUserOperation memory op) private returns (bool) {
        bytes32 hash = keccak256(abi.encode(op.nonce, op.callData));
        vm.prank(ENTRY_POINT);
        (bool ok, bytes memory result) = address(account).call(abi.encodeCall(account.validateUserOp, (op, hash, 0)));
        if (!ok || abi.decode(result, (uint256)) != 0) return false;
        vm.prank(ENTRY_POINT);
        (ok,) = address(account).call(abi.encodeCall(account.executeUserOp, (op, hash)));
        return ok;
    }

    function _stateHash() private view returns (bytes32) {
        uint256 base = uint256(Registry.baseSlot(address(account)));
        uint256 gBase = uint256(Guardians.baseSlot(address(account)));
        bytes32[61] memory slots;
        for (uint256 i; i < 48; ++i) {
            slots[i] = vm.load(address(account), bytes32(base + i));
        }
        for (uint256 i; i < 13; ++i) {
            slots[48 + i] = vm.load(address(account), bytes32(gBase + i));
        }
        return keccak256(abi.encode(slots, address(account).balance, TARGET.balance));
    }

    function _digest(uint8 operation, PackedUserOperation memory op, Signature.Envelope memory env)
        private
        view
        returns (bytes32)
    {
        return Signature.signingDigest(
            Management.domain(operation),
            block.chainid,
            address(account),
            ENTRY_POINT,
            keccak256(abi.encode(op.nonce, op.callData)),
            env
        );
    }

    function _pop(string memory domain, Registry.State memory state, bytes32 hash, bytes32 id, uint64 version)
        private
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(keccak256(bytes(domain)), block.chainid, address(account), hash, id, version, state.policyEpoch)
        );
    }

    function _ecdsa(uint256 testKey, bytes32 digest) private pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(testKey, digest);
        return abi.encodePacked(r, s, v);
    }

    function _mockSig(bytes32 hash, bytes32 digest) private pure returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encode(hash, digest)), new bytes(2388));
    }

    function _material(bytes32 label, uint256 salt) private pure returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encode(label, salt)), new bytes(1280));
    }
}

contract Phase6MigrationInvariantTest is StdInvariant, Test {
    Phase6PolicyHandler private handler;
    QSAccount private account;

    function setUp() public {
        handler = new Phase6PolicyHandler(new MockMLDSAValidator());
        account = handler.account();
        bytes4[] memory selectors = new bytes4[](1);
        selectors[0] = Phase6PolicyHandler.step.selector;
        targetSelector(FuzzSelector(address(handler), selectors));
        targetContract(address(handler));
    }

    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 32
    /// forge-config: default.invariant.fail-on-revert = true
    function invariant_CurrentPolicyAloneControlsMonotonicChanges() public view {
        Registry.State memory state = account.registryState();
        assertGe(state.mode, LEGACY);
        assertLe(state.mode, PQ);
        assertEq(state.policyEpoch, 1 + handler.acceptedPolicyChanges());
        assertEq(state.keyVersion, handler.acceptedKeyChanges());
        assertEq(account.guardianSetVersion(), handler.acceptedGuardianChanges());
        if (state.ready) assertEq(state.keyId, account.derivedKeyId());
        if (state.mode != PQ) {
            assertTrue(state.ecdsaSigner != address(0));
            return;
        }
        assertEq(state.ecdsaSigner, address(0));
        bytes32[3] memory hashes;
        for (uint8 i; i < 3; ++i) {
            Guardians.State memory guardian = account.guardianState(i);
            assertTrue(guardian.configured);
            assertEq(guardian.algorithm, 0x101);
            assertTrue(guardian.pkHash != 0 && guardian.pkHash != state.publicKeyHash);
            hashes[i] = guardian.pkHash;
        }
        assertTrue(hashes[0] != hashes[1] && hashes[0] != hashes[2] && hashes[1] != hashes[2]);
    }
}
