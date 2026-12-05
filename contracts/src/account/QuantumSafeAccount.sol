// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IAccount} from "@account-abstraction/interfaces/IAccount.sol";
import {IAccountExecute} from "@account-abstraction/interfaces/IAccountExecute.sol";
import {IEntryPoint} from "@account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {CanonicalABI as ABI} from "../codec/CanonicalABI.sol";
import {ManagementCodec as Operation} from "../codec/ManagementCodec.sol";
import {SignatureEnvelopeCodec as Signature} from "../codec/SignatureEnvelopeCodec.sol";
import {StorageMode, LEGACY, HYBRID, PQ, INITIAL_POLICY_EPOCH} from "../registry/AccountPolicy.sol";
import {KeyRegistryStorage as Registry} from "../registry/KeyRegistryStorage.sol";
import {ECDSAValidator} from "../validators/ECDSAValidator.sol";
import {IMLDSAValidator} from "../validators/IMLDSAValidator.sol";

contract QuantumSafeAccount is IAccount, IAccountExecute, ReentrancyGuard {
    error InvalidOwner();
    error InvalidEntryPoint();
    error InvalidMLDSAValidator();
    error OnlyEntryPoint();
    error UnsupportedOperation(uint8 operation);
    error UnsupportedMode(uint8 mode);
    error PolicySnapshotMismatch();
    error PQKeyNotReady();
    error SelfCall();
    error ExecutionFailed();
    error InvalidCandidateKeyId();
    error InvalidPublicKeyHash();
    error CandidateVersionMismatch();
    error CandidateKeyUnchanged();
    error InvalidProofOfPossession();

    event PQKeyRegistered(
        bytes32 indexed keyId,
        bytes32 indexed publicKeyHash,
        uint64 keyVersion,
        uint64 policyEpoch,
        bool isReplacement,
        bytes32 aCodeHash,
        bytes32 tCodeHash
    );

    // The registry stores the SKALE parameter set. RegisterPayload uses algorithm ID 0x0101.
    uint8 private constant ML_DSA_44_PARAM_SET = 0;

    IEntryPoint public immutable entryPoint;
    StorageMode public immutable storageMode;
    bytes32 public immutable keySalt;
    IMLDSAValidator public immutable mldsaValidator;

    constructor(
        address owner,
        IEntryPoint entryPoint_,
        StorageMode storageMode_,
        bytes32 salt,
        IMLDSAValidator validator
    ) {
        if (owner == address(0)) revert InvalidOwner();
        if (address(entryPoint_) == address(0)) revert InvalidEntryPoint();
        if (address(validator) == address(0)) revert InvalidMLDSAValidator();
        Registry.deriveKeyId(address(this), salt);
        entryPoint = entryPoint_;
        storageMode = storageMode_;
        keySalt = salt;
        mldsaValidator = validator;
        bytes32 base = Registry.baseSlot(address(this));
        Registry.writeSigner(base, owner);
        Registry.writePolicy(base, LEGACY, INITIAL_POLICY_EPOCH);
    }

    modifier onlyEntryPoint() {
        if (msg.sender != address(entryPoint)) revert OnlyEntryPoint();
        _;
    }

    receive() external payable {}

    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        override
        onlyEntryPoint
        returns (uint256 validationData)
    {
        bytes32 base = Registry.baseSlot(address(this));
        (Operation.Header memory header, bytes calldata payload) = Operation.decodeHeader(userOp.callData);
        (uint8 mode, bytes32 pkHash) = _checkSnapshot(base, header);
        if (header.operation == Operation.EXECUTE) {
            (address target,,) = Operation.decodeExecution(payload);
            if (target == address(this)) revert SelfCall();
        } else {
            Operation.decodeRegister(payload);
        }

        Signature.Envelope memory envelope = Signature.decode(userOp.signature);
        if (
            envelope.mode != mode || envelope.keyId != header.expectedKeyId
                || envelope.policyEpoch != header.expectedEpoch
        ) {
            revert PolicySnapshotMismatch();
        }

        bytes32 digest = Signature.signingDigest(
            Operation.domain(header.operation), block.chainid, address(this), address(entryPoint), userOpHash, envelope
        );
        bool ecdsaValid = true;
        if (mode != PQ) ecdsaValid = ECDSAValidator.isValid(Registry.signer(base), digest, envelope.ecdsaSignature);
        // Hybrid must always evaluate the ML-DSA leg, including with an invalid ECDSA estimation signature.
        bool mldsaValid = true;
        if (mode != LEGACY) mldsaValid = mldsaValidator.verifyRegistered(pkHash, digest, envelope.mldsaSignature);
        bool valid = ecdsaValid && mldsaValid;
        validationData = Signature.packValidationData(!valid, envelope.validUntil, envelope.validAfter);

        if (missingAccountFunds != 0) {
            // EntryPoint independently checks the resulting deposit and handles an unsuccessful prefund.
            (bool paid,) = payable(msg.sender).call{value: missingAccountFunds}("");
            (paid);
        }
    }

    function executeUserOp(PackedUserOperation calldata userOp, bytes32) external override nonReentrant onlyEntryPoint {
        (Operation.Header memory header, bytes calldata payload) = Operation.decodeHeader(userOp.callData);
        bytes32 base = Registry.baseSlot(address(this));
        _checkSnapshot(base, header);
        if (header.operation == Operation.REGISTER) {
            _register(base, header, payload);
            return;
        }
        (address target, uint256 value, bytes calldata data) = Operation.decodeExecution(payload);
        if (target == address(this)) revert SelfCall();
        (bool success,) = target.call{value: value}(data);
        if (!success) revert ExecutionFailed();
    }

    function registryState() external view returns (Registry.State memory) {
        return Registry.state(Registry.baseSlot(address(this)));
    }

    function derivedKeyId() external view returns (bytes32) {
        return Registry.deriveKeyId(address(this), keySalt);
    }

    /// @notice Exports the stored PQ public key for diagnostics.
    /// @return Mode A returns 1,312 zero bytes before PQ key registration. Mode B returns empty bytes.
    function publicKeyCopy() external view returns (bytes memory) {
        return Registry.publicKey(Registry.baseSlot(address(this)), storageMode);
    }

    function precomputedCodeHashes() external view returns (bytes32 a, bytes32 t) {
        return Registry.codeHashes(Registry.baseSlot(address(this)));
    }

    function _register(bytes32 base, Operation.Header memory header, bytes calldata payload) private {
        Operation.RegisterPayload memory p = Operation.decodeRegister(payload);
        if (p.candidateKeyId != Registry.deriveKeyId(address(this), keySalt)) revert InvalidCandidateKeyId();
        if (keccak256(p.newPublicKey) != p.newKeyHash) revert InvalidPublicKeyHash();
        (uint64 currentVersion,,) = Registry.keyMetadata(base);
        if (currentVersion != p.expectedCandidateVersion) revert CandidateVersionMismatch();
        bool replacing = currentVersion != 0;
        if (Registry.keyId(base) != (replacing ? p.candidateKeyId : bytes32(0))) revert InvalidCandidateKeyId();
        if (replacing && p.newKeyHash == Registry.publicKeyHash(base)) revert CandidateKeyUnchanged();

        (address aAddr, address tAddr, bytes32 aCodeHash, bytes32 tCodeHash) =
            mldsaValidator.inspectPrecomputed(p.newKeyHash);
        // A/T addresses are derived from the factory and key hash. Only the code hashes are persisted.
        (aAddr, tAddr);
        bytes32 popDigest = Operation.managementPopDigest(header, payload, block.chainid, address(this));
        if (!mldsaValidator.verifyRegistered(p.newKeyHash, popDigest, p.newKeyPoP)) revert InvalidProofOfPossession();

        uint64 newVersion = currentVersion + 1;
        uint64 newEpoch = header.expectedEpoch + 1;
        // The canonical Register payload has six head words. The first dynamic field is the public key.
        (bytes calldata publicKey,) = ABI.tail(payload, 4 * 32, 6 * 32);
        Registry.writeKey(base, p.candidateKeyId, p.newKeyHash, newVersion, ML_DSA_44_PARAM_SET, true);
        Registry.writePublicKey(base, storageMode, publicKey);
        Registry.writeCodeHashes(base, aCodeHash, tCodeHash);
        Registry.writePolicy(base, LEGACY, newEpoch);
        emit PQKeyRegistered(p.candidateKeyId, p.newKeyHash, newVersion, newEpoch, replacing, aCodeHash, tCodeHash);
    }

    function _checkSnapshot(bytes32 base, Operation.Header memory header)
        private
        view
        returns (uint8 mode, bytes32 pkHash)
    {
        if (header.operation != Operation.EXECUTE && header.operation != Operation.REGISTER) {
            revert UnsupportedOperation(header.operation);
        }
        uint64 epoch;
        (mode, epoch) = Registry.policy(base);
        if (mode != LEGACY && mode != HYBRID && mode != PQ) revert UnsupportedMode(mode);
        if (header.operation == Operation.REGISTER && mode != LEGACY) revert UnsupportedMode(mode);
        if (header.expectedMode != mode || header.expectedEpoch != epoch) {
            revert PolicySnapshotMismatch();
        }

        bytes32 activeKeyId = bytes32(0);
        if (mode != LEGACY) {
            activeKeyId = Registry.keyId(base);
            pkHash = Registry.publicKeyHash(base);
            (, uint8 paramSet, bool ready) = Registry.keyMetadata(base);
            if (activeKeyId == bytes32(0) || pkHash == bytes32(0) || paramSet != ML_DSA_44_PARAM_SET || !ready) {
                revert PQKeyNotReady();
            }
        }
        if (header.expectedKeyId != activeKeyId) revert PolicySnapshotMismatch();
    }
}
