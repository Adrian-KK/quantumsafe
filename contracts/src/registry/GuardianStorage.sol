// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// @dev Account-owned storage (ERC-7562 STO-010). Validation does not access this namespace.
library GuardianStorage {
    error InvalidGuardianIndex();

    uint8 internal constant COUNT = 3;
    bytes32 private constant DOMAIN = keccak256("QuantumSafe.GuardianRegistry.v1");

    struct State {
        bytes32 pkHash;
        uint16 algorithm;
        bool configured;
        address ecdsaAddress;
        bytes32 aCodeHash;
        bytes32 tCodeHash;
    }

    function baseSlot(address account) internal pure returns (bytes32) {
        bytes32 domain = DOMAIN;
        bytes32 slot;
        assembly ("memory-safe") {
            mstore(0, and(account, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(32, domain)
            slot := keccak256(0, 64)
        }
        return slot;
    }

    function setVersion(bytes32 base) internal view returns (uint64 result) {
        assembly ("memory-safe") {
            result := and(sload(base), 0xffffffffffffffff)
        }
    }

    function writeSetVersion(bytes32 base, uint64 version) internal {
        assembly ("memory-safe") {
            sstore(base, version)
        }
    }

    function containsKey(bytes32 base, uint8 skipIndex, bytes32 pkHash) internal view returns (bool found) {
        assembly ("memory-safe") {
            for { let i := 0 } lt(i, 3) { i := add(i, 1) } {
                if and(iszero(eq(i, skipIndex)), eq(sload(add(base, add(1, mul(4, i)))), pkHash)) {
                    found := 1
                    break
                }
            }
        }
    }

    function pqKeyHash(bytes32 base, uint8 index) internal view returns (bytes32 result) {
        bytes32 slot = _entrySlot(base, index);
        assembly ("memory-safe") {
            if eq(and(sload(add(slot, 1)), 0x1ffff), 0x10101) { result := sload(slot) }
        }
    }

    function state(bytes32 base, uint8 index) internal view returns (State memory guardian) {
        bytes32 slot = _entrySlot(base, index);
        assembly ("memory-safe") {
            mstore(guardian, sload(slot))
            let metadata := sload(add(slot, 1))
            mstore(add(guardian, 32), and(metadata, 0xffff))
            mstore(add(guardian, 64), and(shr(16, metadata), 1))
            mstore(add(guardian, 96), and(shr(24, metadata), 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(guardian, 128), sload(add(slot, 2)))
            mstore(add(guardian, 160), sload(add(slot, 3)))
        }
    }

    function write(
        bytes32 base,
        uint8 index,
        bytes32 pkHash,
        uint16 algorithm,
        address ecdsaAddress,
        bytes32 a,
        bytes32 t
    ) internal {
        bytes32 slot = _entrySlot(base, index);
        uint256 metadata = uint256(algorithm) | (1 << 16) | (uint256(uint160(ecdsaAddress)) << 24);
        assembly ("memory-safe") {
            sstore(slot, pkHash)
            sstore(add(slot, 1), metadata)
            sstore(add(slot, 2), a)
            sstore(add(slot, 3), t)
        }
    }

    function _entrySlot(bytes32 base, uint8 index) private pure returns (bytes32 slot) {
        if (index >= COUNT) revert InvalidGuardianIndex();
        assembly ("memory-safe") {
            slot := add(base, add(1, mul(4, index)))
        }
    }
}
