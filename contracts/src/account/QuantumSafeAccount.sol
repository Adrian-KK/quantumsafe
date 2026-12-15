// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IAccount} from "@account-abstraction/interfaces/IAccount.sol";
import {IAccountExecute} from "@account-abstraction/interfaces/IAccountExecute.sol";
import {RecoveryStorage as Recovery} from "../recovery/RecoveryStorage.sol";
import {IEntryPoint} from "@account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {CanonicalABI as ABI} from "../codec/CanonicalABI.sol";
import {ManagementCodec as Operation} from "../codec/ManagementCodec.sol";
import {SignatureEnvelopeCodec as Signature} from "../codec/SignatureEnvelopeCodec.sol";
import {IRecoveryManager} from "../recovery/IRecoveryManager.sol";
import {StorageMode, LEGACY, HYBRID, PQ, INITIAL_POLICY_EPOCH} from "../registry/AccountPolicy.sol";
import {GuardianStorage as Guardians} from "../registry/GuardianStorage.sol";
import {KeyRegistryStorage as Registry} from "../registry/KeyRegistryStorage.sol";
import {ECDSAValidator} from "../validators/ECDSAValidator.sol";
import {IMLDSAValidator} from "../validators/IMLDSAValidator.sol";

contract QuantumSafeAccount is IAccount, IAccountExecute, IRecoveryManager, ReentrancyGuard {
    error InvalidOwner();
    error InvalidEntryPoint();
    error InvalidMLDSAValidator();
    error OnlyEntryPoint();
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
    error MigrationTargetMismatch();
    error GuardianSetVersionMismatch();
    error DuplicateGuardianKey();
    error RotationTargetMismatch();
    error InvalidReplacementKey();

    event PQKeyRegistered(
        bytes32 indexed keyId,
        bytes32 indexed publicKeyHash,
        uint64 keyVersion,
        uint64 policyEpoch,
        bool isReplacement,
        bytes32 aCodeHash,
        bytes32 tCodeHash
    );

    event PolicyMigrated(
        uint8 indexed fromMode,
        uint8 indexed toMode,
        bytes32 indexed keyId,
        uint64 keyVersion,
        bytes32 publicKeyHash,
        uint64 policyEpoch,
        uint64 guardianSetVersion
    );
    event ECDSAKeyRotated(address indexed oldSigner, address indexed newSigner, uint64 policyEpoch);
    event PQKeyRotated(
        bytes32 indexed keyId,
        bytes32 indexed oldPublicKeyHash,
        bytes32 indexed newPublicKeyHash,
        uint64 keyVersion,
        uint64 policyEpoch,
        bytes32 aCodeHash,
        bytes32 tCodeHash
    );
    event GuardianConfigured(
        uint8 indexed guardianIndex,
        uint16 algorithm,
        bytes32 indexed pkHash,
        uint64 guardianSetVersion,
        uint64 policyEpoch
    );

    // The registry stores the SKALE parameter set. RegisterPayload uses algorithm ID 0x0101.
    uint8 private constant ML_DSA_44_PARAM_SET = 0;

    IEntryPoint public immutable entryPoint;
    StorageMode public immutable storageMode;
    bytes32 public immutable keySalt;
    IMLDSAValidator public immutable mldsaValidator;
    uint48 public immutable recoveryDelay;

    constructor(
        address owner,
        IEntryPoint entryPoint_,
        StorageMode storageMode_,
        bytes32 salt,
        IMLDSAValidator validator,
        uint48 delay
    ) {
        if (owner == address(0)) revert InvalidOwner();
        if (address(entryPoint_) == address(0)) revert InvalidEntryPoint();
        if (address(validator) == address(0)) revert InvalidMLDSAValidator();
        Registry.deriveKeyId(address(this), salt);
        Recovery.checkDelay(delay);
        recoveryDelay = delay;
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
        } else if (header.operation == Operation.REGISTER) {
            Operation.decodeRegister(payload);
        } else if (header.operation == Operation.MIGRATE) {
            _validateMigrateHeader(mode, payload);
        } else if (header.operation == Operation.ROTATE) {
            _validateRotateHeader(mode, payload);
        } else if (header.operation == Operation.GUARDIAN_CONFIG) {
            _validateGuardianHeader(mode, payload);
        } else {
            // Authorization covers the canonical payload via userOpHash. Never load R during validation.
            Operation.decodeRecoveryCancel(payload);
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
        (uint8 mode, bytes32 pkHash) = _checkSnapshot(base, header);
        if (header.operation == Operation.REGISTER) {
            _register(base, header, payload);
        } else if (header.operation == Operation.MIGRATE) {
            _migrate(base, mode, header, payload);
        } else if (header.operation == Operation.ROTATE) {
            _rotate(base, mode, pkHash, header, payload);
        } else if (header.operation == Operation.GUARDIAN_CONFIG) {
            _configureGuardian(base, mode, header, payload);
        } else if (header.operation == Operation.RECOVERY_CANCEL) {
            (bytes32 digest, uint64 nonce) = Operation.decodeRecoveryCancel(payload);
            Recovery.State storage s = Recovery.state();
            Recovery.requireQueue(s, digest, nonce);
            Recovery.consume(s);
            emit RecoveryCancelled(digest, nonce);
        } else {
            (address target, uint256 value, bytes calldata data) = Operation.decodeExecution(payload);
            if (target == address(this)) revert SelfCall();
            (bool success,) = target.call{value: value}(data);
            if (!success) revert ExecutionFailed();
        }
    }

    function registryState() external view returns (Registry.State memory result) {
        result = Registry.state(Registry.baseSlot(address(this)));
        // The ABI encodes this static tuple as eight consecutive words.
        assembly ("memory-safe") {
            return(result, 0x100)
        }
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

    function guardianSetVersion() external view returns (uint64) {
        return Guardians.setVersion(Guardians.baseSlot(address(this)));
    }

    function guardianState(uint8 index) external view returns (Guardians.State memory result) {
        result = Guardians.state(Guardians.baseSlot(address(this)), index);
        // The ABI encodes this static tuple as six consecutive words.
        assembly ("memory-safe") {
            return(result, 0xc0)
        }
    }

    /// @inheritdoc IRecoveryManager
    function recoveryState() external view override returns (uint64, bytes32, uint48, uint48) {
        Recovery.State storage s = Recovery.state();
        return (s.nonce, s.queued, s.executeAfter, s.validUntil);
    }

    /// @inheritdoc IRecoveryManager
    function approvePQRecovery(RecoveryRequest calldata r, uint8 index, bytes calldata proof)
        external
        override
        nonReentrant
    {
        ABI.requireReencoding(msg.data[4:], abi.encode(r, index, proof));
        bytes32 digest = _checkRecovery(r);
        if (r.recoveryNonce == type(uint64).max) revert RecoverySnapshotMismatch();
        bytes32 guardian = Guardians.pqKeyHash(Guardians.baseSlot(address(this)), index);
        Recovery.State storage s = Recovery.state();
        if (s.queued != 0) revert RecoveryAlreadyQueued();
        bytes32 first = s.firstApproval[digest];
        if (first == guardian) revert DuplicateRecoveryApproval();
        uint256 earliest = block.timestamp + recoveryDelay;
        if (first != 0 && earliest + 1 days > r.validUntil) revert InsufficientRecoveryWindow();
        _verifyGuardian(guardian, digest, proof);
        if (first == 0) {
            s.firstApproval[digest] = guardian;
            emit RecoveryApproved(digest, s.nonce, guardian);
            return;
        }

        // Bounded by the signed uint48 deadline above.
        // forge-lint: disable-next-line(unsafe-typecast)
        s.executeAfter = uint48(earliest);
        s.validUntil = r.validUntil;
        s.queued = digest;
        emit RecoveryApproved(digest, s.nonce, guardian);
        emit RecoveryQueued(digest, s.nonce, s.executeAfter, r.validUntil);
    }

    /// @inheritdoc IRecoveryManager
    function finalizePQRecovery(RecoveryRequest calldata r, bytes calldata material, bytes calldata pop)
        external
        override
        nonReentrant
    {
        ABI.requireReencoding(msg.data[4:], abi.encode(r, material, pop));
        bytes32 digest = _checkRecovery(r);
        Recovery.State storage s = Recovery.state();
        Recovery.requireQueue(s, digest, r.recoveryNonce);
        if (block.timestamp < s.executeAfter) revert RecoveryTooEarly();
        bool ecdsa = r.targetSlot == 1;
        if (material.length != (ecdsa ? 20 : Registry.PUBLIC_KEY_LENGTH) || keccak256(material) != r.newKeyHash) {
            revert InvalidRecoveryMaterial();
        }

        bytes32 base = Registry.baseSlot(address(this));
        uint64 epoch = r.policyEpoch + 1;
        if (ecdsa) {
            address signer = address(bytes20(material));
            if (signer == address(0)) revert InvalidReplacementKey();
            if (pop.length != ECDSAValidator.SIGNATURE_LENGTH || !ECDSAValidator.isValid(signer, digest, pop)) {
                revert InvalidRecoveryPoP();
            }
            Registry.writeSigner(base, signer);
        } else {
            (,, bytes32 a, bytes32 t) = mldsaValidator.inspectPrecomputed(r.newKeyHash);
            if (
                pop.length != Signature.MLDSA_SIGNATURE_LENGTH
                    || !mldsaValidator.verifyRegistered(r.newKeyHash, digest, pop)
            ) revert InvalidRecoveryPoP();
            _installPQKey(base, r.activeKeyId, r.newKeyHash, r.expectedPQKeyVersion + 1, material, a, t);
        }
        Registry.writePolicy(base, r.mode, epoch);
        Recovery.consume(s);
        emit RecoveryFinalized(digest, r.recoveryNonce, r.targetSlot, r.newKeyHash, epoch);
    }

    /// @inheritdoc IRecoveryManager
    function approveRecoveryCancellation(RecoveryCancelRequest calldata c, uint8 index, bytes calldata proof)
        external
        override
        nonReentrant
    {
        ABI.requireReencoding(msg.data[4:], abi.encode(c, index, proof));
        _checkWindow(c.version, c.mode, c.validAfter, c.validUntil);
        _recoverySnapshot(c.mode, c.activeKeyId, c.policyEpoch, c.guardianSetVersion, c.recoveryNonce);
        Recovery.State storage s = Recovery.state();
        Recovery.requireQueue(s, c.queuedRecoveryDigest, c.recoveryNonce);
        bytes32 digest = keccak256(
            abi.encode(keccak256("QuantumSafe.RecoverCancel.v1"), block.chainid, address(this), address(entryPoint), c)
        );
        bytes32 guardian = Guardians.pqKeyHash(Guardians.baseSlot(address(this)), index);
        _verifyGuardian(guardian, digest, proof);
        bytes32 first = s.firstCancellation[digest];
        if (first == guardian) revert DuplicateRecoveryApproval();
        if (first == 0) {
            s.firstCancellation[digest] = guardian;
            return;
        }
        Recovery.consume(s);
        delete s.firstCancellation[digest];
        emit RecoveryCancelled(c.queuedRecoveryDigest, c.recoveryNonce);
    }

    /// @inheritdoc IRecoveryManager
    function expireRecovery(RecoveryRequest calldata r) external override nonReentrant {
        ABI.exactEnd(msg.data[4:], 13 * 32);
        bytes32 digest = _recoveryDigest(r);
        Recovery.State storage s = Recovery.state();
        Recovery.requireQueue(s, digest, r.recoveryNonce);
        if (block.timestamp <= s.validUntil) revert RecoveryNotExpired();
        Recovery.consume(s);
        emit RecoveryExpired(digest, r.recoveryNonce);
    }

    // Both request structs are static ABI tuples: their fields are encoded inline.
    function _recoveryDigest(RecoveryRequest calldata r) private view returns (bytes32) {
        return keccak256(
            abi.encode(keccak256("QuantumSafe.Recover.v1"), block.chainid, address(this), address(entryPoint), r)
        );
    }

    function _checkWindow(uint8 version, uint8 mode, uint48 start, uint48 end) private view {
        if (version != 1) revert InvalidRecoveryVersion();
        if (mode < LEGACY || mode > PQ) revert RecoveryModeMismatch();
        if (end == 0 || start > block.timestamp || end < block.timestamp || end - start > 30 days) {
            revert InvalidRecoveryWindow();
        }
    }

    function _recoverySnapshot(uint8 mode, bytes32 id, uint64 epoch, uint64 setVersion, uint64 nonce)
        private
        view
        returns (bytes32 signerHash, bytes32 pkHash, uint64 version)
    {
        bytes32 base = Registry.baseSlot(address(this));
        (uint8 currentMode, uint64 currentEpoch) = Registry.policy(base);
        if (mode != currentMode) revert RecoveryModeMismatch();
        bytes32 guardianBase = Guardians.baseSlot(address(this));
        address signer = Registry.signer(base);
        if (
            epoch != currentEpoch || setVersion == 0 || setVersion != Guardians.setVersion(guardianBase)
                || nonce != Recovery.state().nonce || (mode == PQ) != (signer == address(0))
        ) revert RecoverySnapshotMismatch();

        // A registered Legacy candidate is inactive, but its version and collisions still count.
        bytes32 activeId = bytes32(0);
        if (mode == LEGACY) {
            pkHash = Registry.publicKeyHash(base);
            (version,,) = Registry.keyMetadata(base);
            if ((version == 0) != (pkHash == 0) || (version == 0) != (Registry.keyId(base) == 0)) {
                revert RecoverySnapshotMismatch();
            }
        } else {
            (activeId, pkHash, version) = _readyKey(base);
            if (version == 0) revert RecoverySnapshotMismatch();
        }
        if (id != activeId) revert RecoverySnapshotMismatch();
        if (signer != address(0)) signerHash = _ecdsaHash(signer);
        _checkPQGuardians(guardianBase, pkHash, signerHash);
    }

    function _checkRecovery(RecoveryRequest calldata r) private view returns (bytes32) {
        _checkWindow(r.version, r.mode, r.validAfter, r.validUntil);
        (bytes32 signerHash, bytes32 pkHash, uint64 version) =
            _recoverySnapshot(r.mode, r.activeKeyId, r.policyEpoch, r.guardianSetVersion, r.recoveryNonce);
        bool ecdsa = r.targetSlot == 1;
        if (ecdsa
                ? r.mode == PQ || r.newAlgorithm != Operation.ECDSA
                : r.targetSlot != 2 || r.mode == LEGACY || r.newAlgorithm != Operation.MLDSA_44) {
            revert RecoveryTargetMismatch();
        }
        if (r.currentKeyHash != (ecdsa ? signerHash : pkHash) || r.expectedPQKeyVersion != version) {
            revert RecoverySnapshotMismatch();
        }
        if (
            r.newKeyHash == 0 || r.newKeyHash == signerHash || r.newKeyHash == pkHash
                || (ecdsa && r.newKeyHash == _ecdsaHash(address(0)))
        ) revert InvalidReplacementKey();
        _checkDistinctGuardianKey(Guardians.baseSlot(address(this)), Guardians.COUNT, r.newKeyHash);
        return _recoveryDigest(r);
    }

    function _verifyGuardian(bytes32 hash, bytes32 digest, bytes calldata proof) private view {
        if (proof.length != Signature.MLDSA_SIGNATURE_LENGTH || !mldsaValidator.verifyRegistered(hash, digest, proof)) {
            revert InvalidGuardianApproval();
        }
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
        _checkDistinctGuardianKey(Guardians.baseSlot(address(this)), Guardians.COUNT, p.newKeyHash);

        uint64 newVersion = currentVersion + 1;
        uint64 newEpoch = header.expectedEpoch + 1;
        (bytes32 aCodeHash, bytes32 tCodeHash) =
            _replacePQKey(base, p.candidateKeyId, p.newKeyHash, newVersion, header, payload, p.newKeyPoP);
        Registry.writePolicy(base, LEGACY, newEpoch);
        emit PQKeyRegistered(p.candidateKeyId, p.newKeyHash, newVersion, newEpoch, replacing, aCodeHash, tCodeHash);
    }

    function _migrate(bytes32 base, uint8 mode, Operation.Header memory header, bytes calldata payload) private {
        Operation.MigratePayload memory p = _validateMigrateHeader(mode, payload);
        (bytes32 keyId, bytes32 pkHash, uint64 version) = _readyKey(base);
        if (version == 0) revert PQKeyNotReady();
        if (p.targetKeyId != keyId || p.targetKeyHash != pkHash || p.targetKeyVersion != version) {
            revert MigrationTargetMismatch();
        }
        bytes32 guardianBase = Guardians.baseSlot(address(this));
        uint64 setVersion = Guardians.setVersion(guardianBase);
        if (mode == LEGACY) {
            if (p.guardianSetVersion != setVersion) revert GuardianSetVersionMismatch();
            _verifyPQPoP(pkHash, header, payload, p.newKeyPoP);
        } else {
            if (p.guardianSetVersion != setVersion || setVersion == 0) revert PQGuardiansNotReady();
            _checkPQGuardians(guardianBase, pkHash, 0);
            Registry.writeSigner(base, address(0));
        }
        uint64 newEpoch = header.expectedEpoch + 1;
        Registry.writePolicy(base, p.toMode, newEpoch);
        emit PolicyMigrated(mode, p.toMode, keyId, version, pkHash, newEpoch, setVersion);
    }

    function _rotate(bytes32 base, uint8 mode, bytes32 pkHash, Operation.Header memory header, bytes calldata payload)
        private
    {
        Operation.RotatePayload memory p = _validateRotateHeader(mode, payload);
        (uint64 version,,) = Registry.keyMetadata(base);
        if (p.expectedPQKeyVersion != version) revert RotationTargetMismatch();
        if (keccak256(p.newKeyMaterial) != p.newKeyHash) revert InvalidPublicKeyHash();

        uint64 newEpoch = header.expectedEpoch + 1;
        bytes32 guardianBase = Guardians.baseSlot(address(this));
        if (p.targetSlot == 1) {
            address oldSigner = Registry.signer(base);
            if (p.currentKeyHash != _ecdsaHash(oldSigner)) revert RotationTargetMismatch();
            address newSigner = _ecdsaAddress(p.newKeyMaterial);
            if (newSigner == address(0) || newSigner == oldSigner) revert InvalidReplacementKey();
            _checkDistinctGuardianKey(guardianBase, Guardians.COUNT, p.newKeyHash);
            _verifyECDSAPoP(newSigner, header, payload, p.newKeyPoP);
            Registry.writeSigner(base, newSigner);
            emit ECDSAKeyRotated(oldSigner, newSigner, newEpoch);
        } else {
            if (p.currentKeyHash != pkHash || version == 0) revert RotationTargetMismatch();
            if (p.newKeyHash == bytes32(0) || p.newKeyHash == pkHash) revert InvalidReplacementKey();
            _checkDistinctGuardianKey(guardianBase, Guardians.COUNT, p.newKeyHash);
            uint64 newVersion = version + 1;
            (bytes32 aCodeHash, bytes32 tCodeHash) =
                _replacePQKey(base, header.expectedKeyId, p.newKeyHash, newVersion, header, payload, p.newKeyPoP);
            emit PQKeyRotated(header.expectedKeyId, pkHash, p.newKeyHash, newVersion, newEpoch, aCodeHash, tCodeHash);
        }
        Registry.writePolicy(base, mode, newEpoch);
    }

    function _configureGuardian(bytes32 base, uint8 mode, Operation.Header memory header, bytes calldata payload)
        private
    {
        Operation.GuardianPayload memory p = _validateGuardianHeader(mode, payload);
        bytes32 guardianBase = Guardians.baseSlot(address(this));
        uint64 version = Guardians.setVersion(guardianBase);
        if (p.expectedGuardianSetVersion != version) revert GuardianSetVersionMismatch();
        if (p.newKeyHash == bytes32(0) || keccak256(p.newKeyMaterial) != p.newKeyHash) {
            revert InvalidPublicKeyHash();
        }
        if (p.newKeyHash == Registry.publicKeyHash(base)) revert DuplicateGuardianKey();
        if (mode != PQ && p.newKeyHash == _ecdsaHash(Registry.signer(base))) {
            revert DuplicateGuardianKey();
        }
        _checkDistinctGuardianKey(guardianBase, p.guardianIndex, p.newKeyHash);

        address ecdsaAddress;
        bytes32 aCodeHash;
        bytes32 tCodeHash;
        if (p.newAlgorithm == Operation.ECDSA) {
            ecdsaAddress = _ecdsaAddress(p.newKeyMaterial);
            if (ecdsaAddress == address(0)) revert InvalidReplacementKey();
            _verifyECDSAPoP(ecdsaAddress, header, payload, p.newKeyPoP);
        } else {
            (aCodeHash, tCodeHash) = _inspectAndVerifyPQ(p.newKeyHash, header, payload, p.newKeyPoP);
        }
        uint64 newVersion = version + 1;
        uint64 newEpoch = header.expectedEpoch + 1;
        Guardians.write(guardianBase, p.guardianIndex, p.newKeyHash, p.newAlgorithm, ecdsaAddress, aCodeHash, tCodeHash);
        Guardians.writeSetVersion(guardianBase, newVersion);
        Registry.writePolicy(base, mode, newEpoch);
        emit GuardianConfigured(p.guardianIndex, p.newAlgorithm, p.newKeyHash, newVersion, newEpoch);
    }

    function _verifyECDSAPoP(address signer, Operation.Header memory header, bytes calldata payload, bytes memory proof)
        private
        view
    {
        bytes32 digest = Operation.managementPopDigest(header, payload, block.chainid, address(this));
        if (!ECDSAValidator.isValid(signer, digest, proof)) revert InvalidProofOfPossession();
    }

    function _ecdsaAddress(bytes memory material) private pure returns (address signer) {
        // The management decoder has already checked the exact 20-byte ECDSA material length.
        assembly ("memory-safe") {
            signer := shr(96, mload(add(material, 32)))
        }
    }

    function _ecdsaHash(address signer) private pure returns (bytes32 hash) {
        // Equivalent to keccak256(abi.encodePacked(signer)) for a 20-byte address.
        assembly ("memory-safe") {
            mstore(0, shl(96, signer))
            hash := keccak256(0, 20)
        }
    }

    function _verifyPQPoP(bytes32 pkHash, Operation.Header memory header, bytes calldata payload, bytes memory proof)
        private
        view
    {
        bytes32 digest = Operation.managementPopDigest(header, payload, block.chainid, address(this));
        if (!mldsaValidator.verifyRegistered(pkHash, digest, proof)) revert InvalidProofOfPossession();
    }

    function _inspectAndVerifyPQ(
        bytes32 pkHash,
        Operation.Header memory header,
        bytes calldata payload,
        bytes memory proof
    ) private view returns (bytes32 aCodeHash, bytes32 tCodeHash) {
        // A/T addresses are derived from the factory and key hash. Only code hashes are persisted.
        (,, aCodeHash, tCodeHash) = mldsaValidator.inspectPrecomputed(pkHash);
        _verifyPQPoP(pkHash, header, payload, proof);
    }

    function _replacePQKey(
        bytes32 base,
        bytes32 keyId,
        bytes32 pkHash,
        uint64 newVersion,
        Operation.Header memory header,
        bytes calldata payload,
        bytes memory proof
    ) private returns (bytes32 aCodeHash, bytes32 tCodeHash) {
        (aCodeHash, tCodeHash) = _inspectAndVerifyPQ(pkHash, header, payload, proof);
        // The new key is the first tail. ROTATE has seven head words and REGISTER has six.
        uint256 offset = header.operation == Operation.ROTATE ? 5 * 32 : 4 * 32;
        (bytes calldata publicKey,) = ABI.tail(payload, offset, offset + 2 * 32);
        _installPQKey(base, keyId, pkHash, newVersion, publicKey, aCodeHash, tCodeHash);
    }

    function _installPQKey(
        bytes32 base,
        bytes32 keyId,
        bytes32 pkHash,
        uint64 newVersion,
        bytes calldata publicKey,
        bytes32 aCodeHash,
        bytes32 tCodeHash
    ) private {
        Registry.writeKey(base, keyId, pkHash, newVersion, ML_DSA_44_PARAM_SET, true);
        Registry.writePublicKey(base, storageMode, publicKey);
        Registry.writeCodeHashes(base, aCodeHash, tCodeHash);
    }

    function _checkDistinctGuardianKey(bytes32 base, uint8 skipIndex, bytes32 keyHash) private view {
        if (Guardians.containsKey(base, skipIndex, keyHash)) revert DuplicateGuardianKey();
    }

    function _checkPQGuardians(bytes32 base, bytes32 mainKeyHash, bytes32 signerHash) private view {
        bytes32 first = Guardians.pqKeyHash(base, 0);
        bytes32 second = Guardians.pqKeyHash(base, 1);
        bytes32 third = Guardians.pqKeyHash(base, 2);
        bool rejected;
        assembly ("memory-safe") {
            let missing := or(iszero(first), or(iszero(second), iszero(third)))
            let mainKeyCollision := or(eq(first, mainKeyHash), or(eq(second, mainKeyHash), eq(third, mainKeyHash)))
            let duplicate := or(eq(first, second), or(eq(first, third), eq(second, third)))
            let signerCollision := or(eq(first, signerHash), or(eq(second, signerHash), eq(third, signerHash)))
            rejected := or(or(missing, signerCollision), or(mainKeyCollision, duplicate))
        }
        if (rejected) revert PQGuardiansNotReady();
    }

    function _validateMigrateHeader(uint8 mode, bytes calldata payload)
        private
        pure
        returns (Operation.MigratePayload memory p)
    {
        p = Operation.decodeMigrate(payload);
        if (p.fromMode != mode) revert PolicySnapshotMismatch();
    }

    function _validateRotateHeader(uint8 mode, bytes calldata payload)
        private
        pure
        returns (Operation.RotatePayload memory p)
    {
        p = Operation.decodeRotate(payload);
        if ((mode == LEGACY && p.targetSlot != 1) || (mode == PQ && p.targetSlot != 2)) revert UnsupportedMode(mode);
    }

    function _validateGuardianHeader(uint8 mode, bytes calldata payload)
        private
        pure
        returns (Operation.GuardianPayload memory p)
    {
        p = Operation.decodeGuardian(payload);
        if (p.guardianIndex >= Guardians.COUNT) revert Guardians.InvalidGuardianIndex();
        if (mode == PQ && p.newAlgorithm != Operation.MLDSA_44) revert PQGuardianRequired();
    }

    function _checkSnapshot(bytes32 base, Operation.Header memory header)
        private
        view
        returns (uint8 mode, bytes32 pkHash)
    {
        uint64 epoch;
        (mode, epoch) = Registry.policy(base);
        if (mode != LEGACY && mode != HYBRID && mode != PQ) revert UnsupportedMode(mode);
        if (header.operation == Operation.REGISTER && mode != LEGACY) revert UnsupportedMode(mode);
        if (header.operation == Operation.MIGRATE && mode == PQ) revert UnsupportedMode(mode);
        if (header.expectedMode != mode || header.expectedEpoch != epoch) {
            revert PolicySnapshotMismatch();
        }

        bytes32 activeKeyId = bytes32(0);
        if (mode != LEGACY) (activeKeyId, pkHash,) = _readyKey(base);
        if (header.expectedKeyId != activeKeyId) revert PolicySnapshotMismatch();
    }

    function _readyKey(bytes32 base) private view returns (bytes32 keyId, bytes32 pkHash, uint64 version) {
        uint8 paramSet;
        bool ready;
        keyId = Registry.keyId(base);
        pkHash = Registry.publicKeyHash(base);
        (version, paramSet, ready) = Registry.keyMetadata(base);
        if (keyId == bytes32(0) || pkHash == bytes32(0) || paramSet != ML_DSA_44_PARAM_SET || !ready) {
            revert PQKeyNotReady();
        }
    }
}
