// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

library CanonicalABI {
    error NonCanonicalABI();

    function word(bytes calldata data, uint256 offset) internal pure returns (bytes32) {
        if (offset > data.length || data.length - offset < 32) revert NonCanonicalABI();
        return _word(data, offset);
    }

    function uintWord(bytes calldata data, uint256 offset, uint256 max) internal pure returns (uint256 value) {
        value = uint256(word(data, offset));
        if (value > max) revert NonCanonicalABI();
    }

    /// @dev Exact offsets force alignment, ordered non-overlapping tails and no gaps.
    function tail(bytes calldata data, uint256 head, uint256 offset)
        internal
        pure
        returns (bytes calldata value, uint256 next)
    {
        if (uint256(word(data, head)) != offset) revert NonCanonicalABI();
        uint256 length = uint256(word(data, offset));
        uint256 start = offset + 32;
        uint256 remaining = data.length - start;
        uint256 padding = (32 - (length % 32)) % 32;
        if (length > remaining || padding > remaining - length) revert NonCanonicalABI();
        uint256 end = start + length;
        if (padding != 0 && uint256(_word(data, end)) >> (256 - 8 * padding) != 0) revert NonCanonicalABI();
        return (data[start:end], end + padding);
    }

    function exactEnd(bytes calldata data, uint256 end) internal pure {
        if (end != data.length) revert NonCanonicalABI();
    }

    function requireReencoding(bytes calldata data, bytes memory encoded) internal pure {
        if (data.length != encoded.length || keccak256(data) != keccak256(encoded)) revert NonCanonicalABI();
    }

    function _word(bytes calldata data, uint256 offset) private pure returns (bytes32 value) {
        assembly ("memory-safe") {
            value := calldataload(add(data.offset, offset))
        }
    }
}
