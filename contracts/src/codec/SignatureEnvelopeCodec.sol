// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {CanonicalABI as ABI} from "./CanonicalABI.sol";
import {ECDSAValidator} from "../validators/ECDSAValidator.sol";
import {LEGACY, HYBRID, PQ} from "../registry/AccountPolicy.sol";

library SignatureEnvelopeCodec {
    error InvalidEnvelope();

    uint8 internal constant VERSION = 1;
    uint256 internal constant LEGACY_LENGTH = 448;
    uint256 internal constant HYBRID_LENGTH = 2880;
    uint256 internal constant PQ_LENGTH = 2784;
    uint256 internal constant MLDSA_SIGNATURE_LENGTH = 2420;
    uint256 internal constant SIG_VALIDATION_FAILED = 1;

    struct Envelope {
        uint8 version;
        uint8 mode;
        bytes32 keyId;
        uint64 policyEpoch;
        uint48 validAfter;
        uint48 validUntil;
        bytes ecdsaSignature;
        bytes mldsaSignature;
    }

    function decode(bytes calldata encoded) internal pure returns (Envelope memory envelope) {
        if (encoded.length < LEGACY_LENGTH || encoded.length > HYBRID_LENGTH) revert InvalidEnvelope();
        if (ABI.word(encoded, 0) != bytes32(uint256(32))) revert InvalidEnvelope();
        bytes calldata tuple = encoded[32:];
        uint256 version = uint256(ABI.word(tuple, 0));
        uint256 mode = uint256(ABI.word(tuple, 32));
        if (version != VERSION || mode < LEGACY || mode > PQ) revert InvalidEnvelope();
        if (encoded.length != (mode == LEGACY ? LEGACY_LENGTH : mode == HYBRID ? HYBRID_LENGTH : PQ_LENGTH)) {
            revert InvalidEnvelope();
        }
        bytes32 keyId = ABI.word(tuple, 64);
        // ABI.uintWord enforces the target type's upper bound before the cast.
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 epoch = uint64(ABI.uintWord(tuple, 96, type(uint64).max));
        // ABI.uintWord enforces the target type's upper bound before the cast.
        // forge-lint: disable-next-line(unsafe-typecast)
        uint48 afterTime = uint48(ABI.uintWord(tuple, 128, type(uint48).max));
        // ABI.uintWord enforces the target type's upper bound before the cast.
        // forge-lint: disable-next-line(unsafe-typecast)
        uint48 untilTime = uint48(ABI.uintWord(tuple, 160, type(uint48).max));
        if ((mode == LEGACY) != (keyId == bytes32(0)) || (untilTime != 0 && afterTime > untilTime)) {
            revert InvalidEnvelope();
        }

        (bytes calldata ecdsa, uint256 mldsaOffset) = ABI.tail(tuple, 192, 256);
        (bytes calldata mldsa, uint256 end) = ABI.tail(tuple, 224, mldsaOffset);
        ABI.exactEnd(tuple, end);
        if (
            ecdsa.length != (mode == PQ ? 0 : ECDSAValidator.SIGNATURE_LENGTH)
                || mldsa.length != (mode == LEGACY ? 0 : MLDSA_SIGNATURE_LENGTH)
        ) revert InvalidEnvelope();
        if (mode != PQ && !ECDSAValidator.isCanonicalV(ecdsa[64])) revert InvalidEnvelope();

        envelope = Envelope({
            version: VERSION,
            // Mode is already bounded to the three protocol values.
            // forge-lint: disable-next-line(unsafe-typecast)
            mode: uint8(mode),
            keyId: keyId,
            policyEpoch: epoch,
            validAfter: afterTime,
            validUntil: untilTime,
            ecdsaSignature: ecdsa,
            mldsaSignature: mldsa
        });
        ABI.requireReencoding(encoded, abi.encode(envelope));
    }

    function signingDigest(
        bytes32 protocolDomain,
        uint256 chainId,
        address account,
        address entryPoint,
        bytes32 userOpHash,
        Envelope memory envelope
    ) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                protocolDomain,
                chainId,
                account,
                entryPoint,
                userOpHash,
                envelope.version,
                envelope.mode,
                envelope.keyId,
                envelope.policyEpoch,
                envelope.validAfter,
                envelope.validUntil
            )
        );
    }

    function packValidationData(bool sigFailed, uint48 validUntil, uint48 validAfter) internal pure returns (uint256) {
        return (sigFailed ? SIG_VALIDATION_FAILED : 0) | (uint256(validUntil) << 160) | (uint256(validAfter) << 208);
    }
}
