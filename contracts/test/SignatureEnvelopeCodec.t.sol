// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test} from "forge-std/Test.sol";
import {CanonicalABI as ABI} from "../src/codec/CanonicalABI.sol";
import {SignatureEnvelopeCodec as Codec} from "../src/codec/SignatureEnvelopeCodec.sol";
import {ECDSAValidator} from "../src/validators/ECDSAValidator.sol";
import {AnvilTestKeys} from "./helpers/AnvilTestKeys.sol";

contract SignatureEnvelopeCodecTest is Test {
    function decode(bytes calldata data) external pure returns (Codec.Envelope memory) {
        return Codec.decode(data);
    }

    function testEnvelopeBudgetsAndDigests() public pure {
        assertEq(abi.encode(_envelope(1)).length, 448);
        assertEq(abi.encode(_envelope(2)).length, 2880);
        assertEq(abi.encode(_envelope(3)).length, 2784);
        Codec.Envelope memory env = _envelope(2);
        bytes32 domain = keccak256("QuantumSafe.UserOp.v1");
        bytes32 userOpHash = keccak256("fixture");
        bytes memory referenceEncoding =
            abi.encode(domain, uint256(31337), address(0x101), address(0x202), userOpHash, 1, 2, env.keyId, 9, 11, 22);
        assertEq(referenceEncoding.length, 352);
        assertEq(
            Codec.signingDigest(domain, 31337, address(0x101), address(0x202), userOpHash, env),
            keccak256(referenceEncoding)
        );
        uint256 packed = Codec.packValidationData(true, 22, 11);
        assertEq(packed & type(uint160).max, 1);
        assertEq((packed >> 160) & type(uint48).max, 22);
        assertEq(packed >> 208, 11);
        assertEq(Codec.packValidationData(false, 0, 0), 0);
        assertEq(Codec.packValidationData(false, type(uint48).max, type(uint48).max), type(uint256).max << 160);
    }

    function testEnvelopeRejectsInvalidFormatAndWindow() public {
        Codec.Envelope memory env = _envelope(1);
        vm.expectRevert(Codec.InvalidEnvelope.selector);
        this.decode(new bytes(447));
        vm.expectRevert(Codec.InvalidEnvelope.selector);
        this.decode(new bytes(2881));
        env.validUntil = 10;
        vm.expectRevert(Codec.InvalidEnvelope.selector);
        this.decode(abi.encode(env));
        env.validUntil = 0;
        assertEq(this.decode(abi.encode(env)).validAfter, 11);
        env.keyId = bytes32(uint256(1));
        vm.expectRevert(Codec.InvalidEnvelope.selector);
        this.decode(abi.encode(env));
        env = _envelope(3);
        env.keyId = bytes32(0);
        vm.expectRevert(Codec.InvalidEnvelope.selector);
        this.decode(abi.encode(env));
    }

    function testEnvelopeRejectsDirtyOffsetsLengthsAndPadding() public {
        bytes memory good = abi.encode(_envelope(1));
        _rejectWord(good, 0, 64, Codec.InvalidEnvelope.selector);
        _rejectWord(good, 32, 0x101, Codec.InvalidEnvelope.selector);
        _rejectWord(good, 64, 4, Codec.InvalidEnvelope.selector);
        _rejectWord(good, 128, uint256(1) << 64, ABI.NonCanonicalABI.selector);
        _rejectWord(good, 160, uint256(1) << 48, ABI.NonCanonicalABI.selector);
        _rejectWord(good, 192, uint256(1) << 48, ABI.NonCanonicalABI.selector);
        _rejectWord(good, 224, 257, ABI.NonCanonicalABI.selector);
        _rejectWord(good, 256, 256, ABI.NonCanonicalABI.selector);
        _rejectWord(good, 288, type(uint256).max, ABI.NonCanonicalABI.selector);
        _rejectWord(good, 384, 1, ABI.NonCanonicalABI.selector);
        _rejectWord(good, 416, 32, ABI.NonCanonicalABI.selector);
        vm.expectRevert(Codec.InvalidEnvelope.selector);
        this.decode(bytes.concat(good, hex"00"));
    }

    function testECDSARejectsBadVCompactHighSAndFailedRecovery() public view {
        bytes32 digest = keccak256("direct digest");
        uint256 order = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        // 仅测试密钥. Sign the raw digest using public default Anvil account #0.
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(AnvilTestKeys.FIRST, digest);
        address signer = vm.addr(AnvilTestKeys.FIRST);
        assertTrue(ECDSAValidator.isValid(signer, digest, abi.encodePacked(r, s, v)));
        assertFalse(ECDSAValidator.isValid(address(0), digest, abi.encodePacked(r, s, v)));
        assertFalse(ECDSAValidator.isValid(address(this), digest, abi.encodePacked(r, s, v)));
        assertFalse(ECDSAValidator.isValid(signer, digest, abi.encodePacked(r, s)));
        assertFalse(ECDSAValidator.isValid(signer, digest, abi.encodePacked(r, s, uint8(1))));
        assertFalse(ECDSAValidator.isValid(signer, digest, abi.encodePacked(r, order - uint256(s), uint8(55 - v))));
        assertFalse(ECDSAValidator.isValid(signer, digest, abi.encodePacked(bytes32(0), bytes32(0), uint8(27))));
    }

    function testFuzzCanonicalRoundTrip(uint8 modeSeed, uint64 epoch, uint48 afterTime, uint48 untilTime, bytes32 id)
        public
        view
    {
        Codec.Envelope memory env = _envelope(1 + modeSeed % 3);
        env.policyEpoch = epoch;
        env.validAfter = afterTime;
        env.validUntil = untilTime >= afterTime ? untilTime : 0;
        if (env.mode != 1 && id != bytes32(0)) env.keyId = id;
        bytes memory encoded = abi.encode(env);
        assertEq(abi.encode(this.decode(encoded)), encoded);
    }

    function testFuzzRejectsUnexpectedDynamicOffset(uint256 offset) public {
        vm.assume(offset != 256);
        _rejectWord(abi.encode(_envelope(1)), 224, offset, ABI.NonCanonicalABI.selector);
    }

    function _envelope(uint8 mode) private pure returns (Codec.Envelope memory env) {
        bytes memory ecdsa = new bytes(mode == 3 ? 0 : 65);
        if (mode != 3) ecdsa[64] = bytes1(uint8(28));
        env = Codec.Envelope(
            1, mode, mode == 1 ? bytes32(0) : keccak256("PQ id"), 9, 11, 22, ecdsa, new bytes(mode == 1 ? 0 : 2420)
        );
    }

    function _rejectWord(bytes memory data, uint256 offset, uint256 word, bytes4 errorSelector) private {
        bytes32 saved;
        assembly ("memory-safe") {
            let pos := add(add(data, 32), offset)
            saved := mload(pos)
            mstore(pos, word)
        }
        vm.expectRevert(errorSelector);
        this.decode(data);
        assembly ("memory-safe") {
            mstore(add(add(data, 32), offset), saved)
        }
    }
}
