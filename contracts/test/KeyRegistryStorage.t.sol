// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test} from "forge-std/Test.sol";
import {StorageMode, LEGACY, INITIAL_POLICY_EPOCH} from "../src/registry/AccountPolicy.sol";
import {KeyRegistryStorage as Registry} from "../src/registry/KeyRegistryStorage.sol";

contract RegistryHarness {
    StorageMode private immutable mode;
    bytes32 public immutable base;

    constructor(StorageMode mode_) {
        mode = mode_;
        base = Registry.baseSlot(address(this));
    }

    function store(bytes calldata pk, bytes32 salt, uint8 paramSet, bool ready) external {
        Registry.writeSigner(base, address(0xBEEF));
        Registry.writePolicy(base, LEGACY, INITIAL_POLICY_EPOCH);
        Registry.writeKey(base, Registry.deriveKeyId(address(this), salt), keccak256(pk), 15, paramSet, ready);
        Registry.writePublicKey(base, mode, pk);
        Registry.writeCodeHashes(base, keccak256("A"), keccak256("T"));
    }

    function snapshot() external view returns (Registry.State memory, bytes memory, bytes32, bytes32) {
        (bytes32 a, bytes32 t) = Registry.codeHashes(base);
        return (Registry.state(base), Registry.publicKey(base, mode), a, t);
    }
}

contract KeyRegistryStorageTest is Test {
    function testAllSlotsInModeA() public {
        _checkLayout(StorageMode.A, true, 0);
    }

    function testAllSlotsInModeB() public {
        _checkLayout(StorageMode.B, false, 0xA9);
    }

    function testModeAStrictPublicKeyLength() public {
        RegistryHarness registry = new RegistryHarness(StorageMode.A);
        vm.expectRevert(Registry.InvalidPublicKeyLength.selector);
        registry.store(new bytes(1311), bytes32(0), 0, true);
        vm.expectRevert(Registry.InvalidPublicKeyLength.selector);
        registry.store(new bytes(1313), bytes32(0), 0, true);
    }

    function _checkLayout(StorageMode mode, bool ready, uint8 paramSet) private {
        RegistryHarness registry = new RegistryHarness(mode);
        address account = address(registry);
        bytes32 salt = keccak256("fixture salt");
        bytes32 id = keccak256(abi.encode(account, salt));
        bytes32 base = keccak256(abi.encode(account, keccak256("QuantumSafe.KeyRegistry.v1")));
        assertEq(registry.base(), base);

        bytes memory pk = new bytes(1312);
        bytes32[48] memory expected;
        expected[0] = bytes32(uint256(0xBEEF));
        // Numeric expectations are independent of the production constants and packers.
        expected[1] = bytes32(uint256(0x0101));
        expected[2] = id;
        expected[4] = bytes32(uint256(15) | (uint256(paramSet) << 64) | (ready ? uint256(1) << 72 : 0));
        for (uint256 i; i < 41; ++i) {
            bytes32 word = keccak256(abi.encode(i));
            if (mode == StorageMode.A) expected[5 + i] = word;
            assembly ("memory-safe") {
                mstore(add(add(pk, 32), mul(i, 32)), word)
            }
        }
        expected[3] = keccak256(pk);
        expected[46] = keccak256("A");
        expected[47] = keccak256("T");
        registry.store(pk, salt, paramSet, ready);

        for (uint256 i; i < 48; ++i) {
            assertEq(vm.load(account, bytes32(uint256(base) + i)), expected[i], vm.toString(i));
        }
        vm.record();
        (Registry.State memory state, bytes memory loaded, bytes32 a, bytes32 t) = registry.snapshot();
        (bytes32[] memory reads,) = vm.accesses(account);
        assertEq(reads.length, mode == StorageMode.A ? 48 : 7);
        assertEq(loaded, mode == StorageMode.A ? pk : new bytes(0));
        assertEq(state.ecdsaSigner, address(0xBEEF));
        assertEq(state.mode, 1);
        assertEq(state.policyEpoch, 1);
        assertEq(state.keyId, id);
        assertEq(state.publicKeyHash, keccak256(pk));
        assertEq(state.keyVersion, 15);
        assertEq(state.paramSet, paramSet);
        assertEq(state.ready, ready);
        assertEq(a, expected[46]);
        assertEq(t, expected[47]);
    }
}
