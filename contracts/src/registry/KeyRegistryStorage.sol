// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {StorageMode} from "./AccountPolicy.sol";

library KeyRegistryStorage {
    error ZeroKeyId();
    error InvalidPublicKeyLength();

    bytes32 private constant DOMAIN = keccak256("QuantumSafe.KeyRegistry.v1");
    uint256 internal constant PUBLIC_KEY_WORDS = 41;
    uint256 internal constant PUBLIC_KEY_LENGTH = PUBLIC_KEY_WORDS * 32;

    struct State {
        address ecdsaSigner;
        uint8 mode;
        uint64 policyEpoch;
        bytes32 keyId;
        bytes32 publicKeyHash;
        uint64 keyVersion;
        uint8 paramSet;
        bool ready;
    }

    function baseSlot(address account) internal pure returns (bytes32) {
        return keccak256(abi.encode(account, DOMAIN));
    }

    function deriveKeyId(address account, bytes32 salt) internal pure returns (bytes32 id) {
        id = keccak256(abi.encode(account, salt));
        if (id == bytes32(0)) revert ZeroKeyId();
    }

    function signer(bytes32 base) internal view returns (address) {
        return address(uint160(uint256(_load(base, 0))));
    }

    function writeSigner(bytes32 base, address ecdsaSigner) internal {
        _store(base, 0, bytes32(uint256(uint160(ecdsaSigner))));
    }

    function policy(bytes32 base) internal view returns (uint8 mode, uint64 epoch) {
        uint256 word = uint256(_load(base, 1));
        // Truncate to the low 8 bits and the following 64 bits of the packed word.
        // forge-lint: disable-next-line(unsafe-typecast)
        return (uint8(word), uint64(word >> 8));
    }

    function writePolicy(bytes32 base, uint8 mode, uint64 epoch) internal {
        _store(base, 1, bytes32(uint256(mode) | (uint256(epoch) << 8)));
    }

    function keyId(bytes32 base) internal view returns (bytes32) {
        return _load(base, 2);
    }

    function publicKeyHash(bytes32 base) internal view returns (bytes32) {
        return _load(base, 3);
    }

    function keyMetadata(bytes32 base) internal view returns (uint64 version, uint8 paramSet, bool ready) {
        uint256 word = uint256(_load(base, 4));
        // Truncate to the low 64 bits and the following 8 bits of the packed word.
        // forge-lint: disable-next-line(unsafe-typecast)
        return (uint64(word), uint8(word >> 64), word & (1 << 72) != 0);
    }

    function writeKey(bytes32 base, bytes32 id, bytes32 pkHash, uint64 version, uint8 paramSet, bool ready) internal {
        _store(base, 2, id);
        _store(base, 3, pkHash);
        _store(base, 4, bytes32(uint256(version) | (uint256(paramSet) << 64) | (ready ? 1 << 72 : 0)));
    }

    function state(bytes32 base) internal view returns (State memory result) {
        result.ecdsaSigner = signer(base);
        (result.mode, result.policyEpoch) = policy(base);
        result.keyId = keyId(base);
        result.publicKeyHash = publicKeyHash(base);
        (result.keyVersion, result.paramSet, result.ready) = keyMetadata(base);
    }

    /// @dev Diagnostic export reads the stored copy directly, including zero-filled unwritten slots.
    function publicKey(bytes32 base, StorageMode mode) internal view returns (bytes memory pk) {
        if (mode == StorageMode.B) return new bytes(0);
        pk = new bytes(PUBLIC_KEY_LENGTH);
        for (uint256 i; i < PUBLIC_KEY_WORDS; ++i) {
            bytes32 word = _load(base, 5 + i);
            assembly ("memory-safe") {
                mstore(add(add(pk, 32), mul(i, 32)), word)
            }
        }
    }

    function writePublicKey(bytes32 base, StorageMode mode, bytes calldata pk) internal {
        if (mode == StorageMode.B) return;
        if (pk.length != PUBLIC_KEY_LENGTH) revert InvalidPublicKeyLength();
        for (uint256 i; i < PUBLIC_KEY_WORDS; ++i) {
            bytes32 word;
            assembly ("memory-safe") {
                word := calldataload(add(pk.offset, mul(i, 32)))
            }
            _store(base, 5 + i, word);
        }
    }

    function codeHashes(bytes32 base) internal view returns (bytes32 a, bytes32 t) {
        return (_load(base, 46), _load(base, 47));
    }

    function writeCodeHashes(bytes32 base, bytes32 a, bytes32 t) internal {
        _store(base, 46, a);
        _store(base, 47, t);
    }

    function _load(bytes32 base, uint256 offset) private view returns (bytes32 value) {
        assembly ("memory-safe") {
            value := sload(add(base, offset))
        }
    }

    function _store(bytes32 base, uint256 offset, bytes32 value) private {
        assembly ("memory-safe") {
            sstore(add(base, offset), value)
        }
    }
}
