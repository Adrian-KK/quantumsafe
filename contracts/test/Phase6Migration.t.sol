// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

// Spec §7.1: the ECDSA key must still be uncompromised when migration happens.
// A new-key PoP shows possession only. A stolen ECDSA key can authorize an attacker-chosen PQ key.
import {Vm} from "forge-std/Vm.sol";
import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {IEntryPoint} from "@account-abstraction/interfaces/IEntryPoint.sol";
import {QuantumSafeAccount} from "../src/account/QuantumSafeAccount.sol";
import {ManagementCodec as Management} from "../src/codec/ManagementCodec.sol";
import {KeyRegistryStorage as Registry} from "../src/registry/KeyRegistryStorage.sol";
import {GuardianStorage as Guardians} from "../src/registry/GuardianStorage.sol";
import {StorageMode, LEGACY, HYBRID, PQ} from "../src/registry/AccountPolicy.sol";
import {Phase6Operations} from "./helpers/Phase6Operations.sol";

contract Phase6MigrationTest is Phase6Operations {
    struct Expected {
        Registry.State registry;
        Guardians.State[3] guardians;
        bytes publicKey;
        bytes32 aCodeHash;
        bytes32 tCodeHash;
        uint64 guardianVersion;
    }

    struct Change {
        bytes32 keyId;
        bytes32 pkHash;
        bytes material;
        uint8 destination;
        uint8 index;
        uint16 algorithm;
    }

    function setUp() public override {
        super.setUp();
        _prepareAll();
    }

    function testModeAFullJourney() public {
        _journey(accountA);
    }

    function testModeBFullJourney() public {
        _journey(accountB);
    }

    function testModeALegacyECDSARotation() public {
        _legacyRotation(accountA);
    }

    function testModeBLegacyECDSARotation() public {
        _legacyRotation(accountB);
    }

    function testModeAHybridECDSAGuardian() public {
        _hybridGuardian(accountA);
    }

    function testModeBHybridECDSAGuardian() public {
        _hybridGuardian(accountB);
    }

    function _initial(QuantumSafeAccount account) private returns (Expected memory state) {
        state.registry.ecdsaSigner = address(bytes20(_publicKey("owner1")));
        state.registry.mode = LEGACY;
        state.registry.policyEpoch = 1;
        state.publicKey = new bytes(account.storageMode() == StorageMode.A ? 1312 : 0);
    }

    // Spec §7.1 applies at Legacy → Hybrid, where the current ECDSA key authorizes the handoff.
    function _journey(QuantumSafeAccount account) private {
        Expected memory state = _initial(account);
        string[] memory journey = _steps(account);
        for (uint256 i; i < journey.length; ++i) {
            _step(account, journey[i], state);
        }
        assertEq(state.registry.mode, PQ);
        assertEq(state.registry.keyVersion, 3);
        assertEq(state.guardianVersion, 5);
    }

    function _legacyRotation(QuantumSafeAccount account) private {
        Expected memory state = _initial(account);
        _step(account, "legacyExecute", state);
        _step(account, "legacyECDSARotate", state);
        _step(account, "legacyNewOwner", state);
        assertEq(state.registry.ecdsaSigner, address(bytes20(_publicKey("owner2"))));
        assertEq(state.registry.mode, LEGACY);
    }

    function _hybridGuardian(QuantumSafeAccount account) private {
        Expected memory state = _initial(account);
        _step(account, "legacyExecute", state);
        _step(account, "register", state);
        _step(account, "legacyGuardian", state);
        _step(account, "legacyToHybrid", state);
        _step(account, "hybridExecute", state);
        _step(account, "hybridECDSAGuardian", state);
        assertEq(state.guardians[2].ecdsaAddress, address(bytes20(_publicKey("guardianAlt"))));
        assertEq(state.registry.mode, HYBRID);
    }

    function _step(QuantumSafeAccount account, string memory label, Expected memory state) private {
        PackedUserOperation memory op = _case(account, label);
        (Management.Header memory h, Change memory change) = this.decodeChange(op.callData);
        assertEq(h.expectedMode, state.registry.mode, label);
        assertEq(h.expectedEpoch, state.registry.policyEpoch, label);
        assertEq(_nonce(account), op.nonce, label);
        uint256 deposit = ep.balanceOf(address(account));
        uint256 wallet = address(account).balance;
        uint256 recipient = RECIPIENT.balance;
        vm.recordLogs();
        _handle(op);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 cost = _assertResult(logs, op, true);
        assertEq(_nonce(account), op.nonce + 1, label);
        assertGt(cost, 0, label);
        assertEq(ep.balanceOf(address(account)), deposit - cost, label);
        uint256 transfer = h.operation == Management.EXECUTE ? 1 : 0;
        assertEq(address(account).balance, wallet - transfer, label);
        assertEq(RECIPIENT.balance, recipient + transfer, label);

        if (h.operation != Management.EXECUTE) {
            (bytes32[] memory topics, bytes memory data) = _update(account, state, h.operation, change);
            uint256 matched;
            for (uint256 i; i < logs.length; ++i) {
                if (logs[i].emitter != address(account)) continue;
                assertEq(keccak256(abi.encode(logs[i].topics)), keccak256(abi.encode(topics)), label);
                assertEq(logs[i].data, data, label);
                ++matched;
            }
            assertEq(matched, 1, label);
        }
        _assertState(account, state);
    }

    function _update(QuantumSafeAccount account, Expected memory state, uint8 operation, Change memory change)
        private
        view
        returns (bytes32[] memory topics, bytes memory data)
    {
        Registry.State memory registry = state.registry;
        ++registry.policyEpoch;
        if (operation == Management.MIGRATE) {
            topics = new bytes32[](4);
            topics[0] = QuantumSafeAccount.PolicyMigrated.selector;
            topics[1] = bytes32(uint256(registry.mode));
            topics[2] = bytes32(uint256(change.destination));
            topics[3] = registry.keyId;
            registry.mode = change.destination;
            if (registry.mode == PQ) registry.ecdsaSigner = address(0);
            data = abi.encode(registry.keyVersion, registry.publicKeyHash, registry.policyEpoch, state.guardianVersion);
        } else if (operation == Management.GUARDIAN_CONFIG) {
            topics = new bytes32[](3);
            topics[0] = QuantumSafeAccount.GuardianConfigured.selector;
            topics[1] = bytes32(uint256(change.index));
            topics[2] = change.pkHash;
            Guardians.State memory guardian = Guardians.State(change.pkHash, change.algorithm, true, address(0), 0, 0);
            if (change.algorithm == Management.ECDSA) {
                guardian.ecdsaAddress = address(bytes20(change.material));
            } else {
                (address a, address t) = _keyData(change.pkHash);
                guardian.aCodeHash = a.codehash;
                guardian.tCodeHash = t.codehash;
            }
            state.guardians[change.index] = guardian;
            ++state.guardianVersion;
            data = abi.encode(change.algorithm, state.guardianVersion, registry.policyEpoch);
        } else if (change.algorithm == Management.ECDSA) {
            topics = new bytes32[](3);
            topics[0] = QuantumSafeAccount.ECDSAKeyRotated.selector;
            topics[1] = bytes32(uint256(uint160(registry.ecdsaSigner)));
            registry.ecdsaSigner = address(bytes20(change.material));
            topics[2] = bytes32(uint256(uint160(registry.ecdsaSigner)));
            data = abi.encode(registry.policyEpoch);
        } else {
            bytes32 oldHash = registry.publicKeyHash;
            registry.publicKeyHash = change.pkHash;
            ++registry.keyVersion;
            registry.ready = true;
            (address a, address t) = _keyData(change.pkHash);
            assertEq(a.code.length, 12289);
            assertEq(t.code.length, 3137);
            state.aCodeHash = a.codehash;
            state.tCodeHash = t.codehash;
            if (account.storageMode() == StorageMode.A) state.publicKey = change.material;
            if (operation == Management.REGISTER) {
                registry.keyId = change.keyId;
                topics = new bytes32[](3);
                topics[0] = QuantumSafeAccount.PQKeyRegistered.selector;
                topics[1] = registry.keyId;
                topics[2] = change.pkHash;
                data = abi.encode(registry.keyVersion, registry.policyEpoch, false, state.aCodeHash, state.tCodeHash);
            } else {
                topics = new bytes32[](4);
                topics[0] = QuantumSafeAccount.PQKeyRotated.selector;
                topics[1] = registry.keyId;
                topics[2] = oldHash;
                topics[3] = change.pkHash;
                data = abi.encode(registry.keyVersion, registry.policyEpoch, state.aCodeHash, state.tCodeHash);
            }
        }
        state.registry = registry;
    }

    function _assertState(QuantumSafeAccount account, Expected memory state) private view {
        assertEq(abi.encode(account.registryState()), abi.encode(state.registry));
        assertEq(account.publicKeyCopy(), state.publicKey);
        assertEq(account.guardianSetVersion(), state.guardianVersion);
        address sender = address(account);
        uint256 base = uint256(Registry.baseSlot(sender));
        assertEq(vm.load(sender, bytes32(base)), bytes32(uint256(uint160(state.registry.ecdsaSigner))));
        assertEq(
            vm.load(sender, bytes32(base + 1)), bytes32(uint256(state.registry.policyEpoch) << 8 | state.registry.mode)
        );
        assertEq(vm.load(sender, bytes32(base + 2)), state.registry.keyId);
        assertEq(vm.load(sender, bytes32(base + 3)), state.registry.publicKeyHash);
        uint256 metadata = uint256(state.registry.keyVersion) | (state.registry.ready ? uint256(1) << 72 : 0);
        assertEq(vm.load(sender, bytes32(base + 4)), bytes32(metadata));
        for (uint256 i; i < 41; ++i) {
            bytes32 expected;
            if (state.publicKey.length != 0) {
                bytes memory publicKey = state.publicKey;
                assembly ("memory-safe") {
                    expected := mload(add(add(publicKey, 32), mul(i, 32)))
                }
            }
            assertEq(vm.load(sender, bytes32(base + 5 + i)), expected);
        }
        assertEq(vm.load(sender, bytes32(base + 46)), state.aCodeHash);
        assertEq(vm.load(sender, bytes32(base + 47)), state.tCodeHash);
        for (uint8 i; i < 3; ++i) {
            assertEq(abi.encode(account.guardianState(i)), abi.encode(state.guardians[i]));
        }
    }

    function decodeChange(bytes calldata callData) external pure returns (Management.Header memory h, Change memory c) {
        bytes calldata payload;
        (h, payload) = Management.decodeHeader(callData);
        if (h.operation == Management.REGISTER) {
            Management.RegisterPayload memory p = Management.decodeRegister(payload);
            c = Change(p.candidateKeyId, p.newKeyHash, p.newPublicKey, 0, 0, p.newAlgorithm);
        } else if (h.operation == Management.MIGRATE) {
            Management.MigratePayload memory p = Management.decodeMigrate(payload);
            c.destination = p.toMode;
        } else if (h.operation == Management.ROTATE) {
            Management.RotatePayload memory p = Management.decodeRotate(payload);
            c = Change(0, p.newKeyHash, p.newKeyMaterial, 0, 0, p.newAlgorithm);
        } else if (h.operation == Management.GUARDIAN_CONFIG) {
            Management.GuardianPayload memory p = Management.decodeGuardian(payload);
            c = Change(0, p.newKeyHash, p.newKeyMaterial, 0, p.guardianIndex, p.newAlgorithm);
        }
    }
}
