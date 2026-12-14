// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IAccountExecute} from "@account-abstraction/interfaces/IAccountExecute.sol";
import {CanonicalABI as ABI} from "./CanonicalABI.sol";
import {LEGACY, HYBRID, PQ} from "../registry/AccountPolicy.sol";

library ManagementCodec {
    error InvalidSelector();
    error UnknownOperation(uint8 operation);
    error InvalidManagementPayload();
    error NoIndependentPoP();

    uint8 internal constant EXECUTE = 0;
    uint8 internal constant REGISTER = 1;
    uint8 internal constant MIGRATE = 2;
    uint8 internal constant ROTATE = 3;
    uint8 internal constant GUARDIAN_CONFIG = 4;
    uint8 internal constant RECOVERY_CANCEL = 5;
    uint16 internal constant ECDSA = 0x0001;
    uint16 internal constant MLDSA_44 = 0x0101;

    struct Header {
        uint8 operation;
        uint8 expectedMode;
        bytes32 expectedKeyId;
        uint64 expectedEpoch;
    }

    struct RegisterPayload {
        bytes32 candidateKeyId;
        uint64 expectedCandidateVersion;
        uint16 newAlgorithm;
        bytes32 newKeyHash;
        bytes newPublicKey;
        bytes newKeyPoP;
    }

    struct MigratePayload {
        uint8 fromMode;
        uint8 toMode;
        bytes32 targetKeyId;
        uint64 targetKeyVersion;
        bytes32 targetKeyHash;
        uint64 guardianSetVersion;
        bytes newKeyPoP;
    }

    struct RotatePayload {
        uint8 targetSlot;
        bytes32 currentKeyHash;
        uint64 expectedPQKeyVersion;
        uint16 newAlgorithm;
        bytes32 newKeyHash;
        bytes newKeyMaterial;
        bytes newKeyPoP;
    }

    struct GuardianPayload {
        uint64 expectedGuardianSetVersion;
        uint8 guardianIndex;
        uint16 newAlgorithm;
        bytes32 newKeyHash;
        bytes newKeyMaterial;
        bytes newKeyPoP;
    }

    function decodeHeader(bytes calldata callData)
        internal
        pure
        returns (Header memory header, bytes calldata payload)
    {
        if (callData.length < 4 || bytes4(callData[:4]) != IAccountExecute.executeUserOp.selector) {
            revert InvalidSelector();
        }
        bytes calldata args = callData[4:];
        // ABI.uintWord enforces the target type's upper bound before the cast.
        // forge-lint: disable-next-line(unsafe-typecast)
        header.operation = uint8(ABI.uintWord(args, 0, type(uint8).max));
        if (header.operation > RECOVERY_CANCEL) revert UnknownOperation(header.operation);
        // ABI.uintWord enforces the target type's upper bound before the cast.
        // forge-lint: disable-next-line(unsafe-typecast)
        header.expectedMode = uint8(ABI.uintWord(args, 32, type(uint8).max));
        header.expectedKeyId = ABI.word(args, 64);
        // ABI.uintWord enforces the target type's upper bound before the cast.
        // forge-lint: disable-next-line(unsafe-typecast)
        header.expectedEpoch = uint64(ABI.uintWord(args, 96, type(uint64).max));
        uint256 end;
        (payload, end) = ABI.tail(args, 128, 160);
        ABI.exactEnd(args, end);
        ABI.requireReencoding(
            args, abi.encode(header.operation, header.expectedMode, header.expectedKeyId, header.expectedEpoch, payload)
        );
    }

    function decodeExecution(bytes calldata payload)
        internal
        pure
        returns (address to, uint256 value, bytes calldata data)
    {
        // ABI.uintWord enforces the target type's upper bound before the cast.
        // forge-lint: disable-next-line(unsafe-typecast)
        to = address(uint160(ABI.uintWord(payload, 0, type(uint160).max)));
        value = uint256(ABI.word(payload, 32));
        uint256 end;
        (data, end) = ABI.tail(payload, 64, 96);
        ABI.exactEnd(payload, end);
        ABI.requireReencoding(payload, abi.encode(to, value, data));
    }

    function decodeRegister(bytes calldata payload) internal pure returns (RegisterPayload memory p) {
        p.candidateKeyId = ABI.word(payload, 0);
        // ABI.uintWord enforces the target type's upper bound before the cast.
        // forge-lint: disable-next-line(unsafe-typecast)
        p.expectedCandidateVersion = uint64(ABI.uintWord(payload, 32, type(uint64).max));
        // ABI.uintWord enforces the target type's upper bound before the cast.
        // forge-lint: disable-next-line(unsafe-typecast)
        p.newAlgorithm = uint16(ABI.uintWord(payload, 64, type(uint16).max));
        p.newKeyHash = ABI.word(payload, 96);
        if (p.newAlgorithm != MLDSA_44) revert InvalidManagementPayload();
        (bytes calldata material, bytes calldata pop) = _keyTails(payload, 128, 192, p.newAlgorithm);
        p.newPublicKey = material;
        p.newKeyPoP = pop;
        ABI.requireReencoding(
            payload,
            abi.encode(
                p.candidateKeyId, p.expectedCandidateVersion, p.newAlgorithm, p.newKeyHash, p.newPublicKey, p.newKeyPoP
            )
        );
    }

    function decodeMigrate(bytes calldata payload) internal pure returns (MigratePayload memory p) {
        // ABI.uintWord enforces the target type's upper bound before the cast.
        // forge-lint: disable-next-line(unsafe-typecast)
        p.fromMode = uint8(ABI.uintWord(payload, 0, type(uint8).max));
        // ABI.uintWord enforces the target type's upper bound before the cast.
        // forge-lint: disable-next-line(unsafe-typecast)
        p.toMode = uint8(ABI.uintWord(payload, 32, type(uint8).max));
        p.targetKeyId = ABI.word(payload, 64);
        // ABI.uintWord enforces the target type's upper bound before the cast.
        // forge-lint: disable-next-line(unsafe-typecast)
        p.targetKeyVersion = uint64(ABI.uintWord(payload, 96, type(uint64).max));
        p.targetKeyHash = ABI.word(payload, 128);
        // ABI.uintWord enforces the target type's upper bound before the cast.
        // forge-lint: disable-next-line(unsafe-typecast)
        p.guardianSetVersion = uint64(ABI.uintWord(payload, 160, type(uint64).max));
        (bytes calldata pop, uint256 end) = ABI.tail(payload, 192, 224);
        ABI.exactEnd(payload, end);
        if (p.fromMode == LEGACY && p.toMode == HYBRID) {
            if (pop.length != 2420) revert InvalidManagementPayload();
        } else if (p.fromMode != HYBRID || p.toMode != PQ || pop.length != 0) {
            revert InvalidManagementPayload();
        }
        p.newKeyPoP = pop;
        ABI.requireReencoding(
            payload,
            abi.encode(
                p.fromMode,
                p.toMode,
                p.targetKeyId,
                p.targetKeyVersion,
                p.targetKeyHash,
                p.guardianSetVersion,
                p.newKeyPoP
            )
        );
    }

    function decodeRotate(bytes calldata payload) internal pure returns (RotatePayload memory p) {
        // ABI.uintWord enforces the target type's upper bound before the cast.
        // forge-lint: disable-next-line(unsafe-typecast)
        p.targetSlot = uint8(ABI.uintWord(payload, 0, type(uint8).max));
        p.currentKeyHash = ABI.word(payload, 32);
        // ABI.uintWord enforces the target type's upper bound before the cast.
        // forge-lint: disable-next-line(unsafe-typecast)
        p.expectedPQKeyVersion = uint64(ABI.uintWord(payload, 64, type(uint64).max));
        // ABI.uintWord enforces the target type's upper bound before the cast.
        // forge-lint: disable-next-line(unsafe-typecast)
        p.newAlgorithm = uint16(ABI.uintWord(payload, 96, type(uint16).max));
        p.newKeyHash = ABI.word(payload, 128);
        if (!((p.targetSlot == 1 && p.newAlgorithm == ECDSA) || (p.targetSlot == 2 && p.newAlgorithm == MLDSA_44))) {
            revert InvalidManagementPayload();
        }
        (bytes calldata material, bytes calldata pop) = _keyTails(payload, 160, 224, p.newAlgorithm);
        p.newKeyMaterial = material;
        p.newKeyPoP = pop;
        ABI.requireReencoding(
            payload,
            abi.encode(
                p.targetSlot,
                p.currentKeyHash,
                p.expectedPQKeyVersion,
                p.newAlgorithm,
                p.newKeyHash,
                p.newKeyMaterial,
                p.newKeyPoP
            )
        );
    }

    function decodeGuardian(bytes calldata payload) internal pure returns (GuardianPayload memory p) {
        // ABI.uintWord enforces the target type's upper bound before the cast.
        // forge-lint: disable-next-line(unsafe-typecast)
        p.expectedGuardianSetVersion = uint64(ABI.uintWord(payload, 0, type(uint64).max));
        // ABI.uintWord enforces the target type's upper bound before the cast.
        // forge-lint: disable-next-line(unsafe-typecast)
        p.guardianIndex = uint8(ABI.uintWord(payload, 32, type(uint8).max));
        // ABI.uintWord enforces the target type's upper bound before the cast.
        // forge-lint: disable-next-line(unsafe-typecast)
        p.newAlgorithm = uint16(ABI.uintWord(payload, 64, type(uint16).max));
        p.newKeyHash = ABI.word(payload, 96);
        (bytes calldata material, bytes calldata pop) = _keyTails(payload, 128, 192, p.newAlgorithm);
        p.newKeyMaterial = material;
        p.newKeyPoP = pop;
        ABI.requireReencoding(
            payload,
            abi.encode(
                p.expectedGuardianSetVersion,
                p.guardianIndex,
                p.newAlgorithm,
                p.newKeyHash,
                p.newKeyMaterial,
                p.newKeyPoP
            )
        );
    }

    function decodeRecoveryCancel(bytes calldata payload) internal pure returns (bytes32 digest, uint64 nonce) {
        ABI.exactEnd(payload, 64);
        digest = ABI.word(payload, 0);
        // forge-lint: disable-next-line(unsafe-typecast)
        nonce = uint64(ABI.uintWord(payload, 32, type(uint64).max));
    }

    function domain(uint8 operation) internal pure returns (bytes32) {
        if (operation == EXECUTE) return keccak256("QuantumSafe.UserOp.v1");
        if (operation == REGISTER) return keccak256("QuantumSafe.Register.v1");
        if (operation == MIGRATE) return keccak256("QuantumSafe.Migrate.v1");
        if (operation == ROTATE) return keccak256("QuantumSafe.Rotate.v1");
        if (operation == GUARDIAN_CONFIG) return keccak256("QuantumSafe.GuardianConfig.v1");
        if (operation == RECOVERY_CANCEL) return keccak256("QuantumSafe.RecoveryCancel.v1");
        revert UnknownOperation(operation);
    }

    function managementPopDigest(Header memory header, bytes calldata payload, uint256 chainId, address account)
        internal
        pure
        returns (bytes32)
    {
        uint8 op = header.operation;
        uint64 epoch = header.expectedEpoch;
        if (op == REGISTER) {
            RegisterPayload memory p = decodeRegister(payload);
            return _popDigest(
                keccak256("QuantumSafe.Register.v1.PoP"),
                chainId,
                account,
                p.newKeyHash,
                p.candidateKeyId,
                p.expectedCandidateVersion,
                epoch
            );
        }
        if (op == MIGRATE) {
            MigratePayload memory p = decodeMigrate(payload);
            if (p.fromMode != LEGACY) revert NoIndependentPoP();
            return _popDigest(
                keccak256("QuantumSafe.Migrate.v1.PoP"),
                chainId,
                account,
                p.targetKeyHash,
                p.targetKeyId,
                p.targetKeyVersion,
                epoch
            );
        }
        if (op == ROTATE) {
            RotatePayload memory p = decodeRotate(payload);
            bytes32 keyId = p.targetSlot == 2 ? header.expectedKeyId : bytes32(0);
            return _popDigest(
                keccak256("QuantumSafe.Rotate.v1.PoP"),
                chainId,
                account,
                p.newKeyHash,
                keyId,
                p.expectedPQKeyVersion,
                epoch
            );
        }
        if (op == GUARDIAN_CONFIG) {
            GuardianPayload memory p = decodeGuardian(payload);
            return _popDigest(
                keccak256("QuantumSafe.GuardianConfig.v1.PoP"),
                chainId,
                account,
                p.newKeyHash,
                bytes32(uint256(p.guardianIndex)),
                p.expectedGuardianSetVersion,
                epoch
            );
        }
        if (op == EXECUTE || op == RECOVERY_CANCEL) revert NoIndependentPoP();
        revert UnknownOperation(op);
    }

    function _popDigest(
        bytes32 popDomain,
        uint256 chainId,
        address account,
        bytes32 newKeyHash,
        bytes32 targetKeyId,
        uint64 targetKeyVersion,
        uint64 expectedEpoch
    ) private pure returns (bytes32) {
        return keccak256(
            abi.encode(popDomain, chainId, account, newKeyHash, targetKeyId, targetKeyVersion, expectedEpoch)
        );
    }

    function _keyTails(bytes calldata payload, uint256 head, uint256 tails, uint16 algorithm)
        private
        pure
        returns (bytes calldata material, bytes calldata pop)
    {
        if (algorithm != ECDSA && algorithm != MLDSA_44) revert InvalidManagementPayload();
        uint256 popStart;
        uint256 end;
        (material, popStart) = ABI.tail(payload, head, tails);
        (pop, end) = ABI.tail(payload, head + 32, popStart);
        ABI.exactEnd(payload, end);
        if (algorithm == ECDSA
                ? material.length != 20 || pop.length != 65
                : material.length != 1312 || pop.length != 2420) {
            revert InvalidManagementPayload();
        }
    }
}
