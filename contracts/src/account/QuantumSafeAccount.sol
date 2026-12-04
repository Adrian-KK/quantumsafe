// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IAccount} from "@account-abstraction/interfaces/IAccount.sol";
import {IAccountExecute} from "@account-abstraction/interfaces/IAccountExecute.sol";
import {IEntryPoint} from "@account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {ManagementCodec as Operation} from "../codec/ManagementCodec.sol";
import {SignatureEnvelopeCodec as Signature} from "../codec/SignatureEnvelopeCodec.sol";
import {StorageMode, LEGACY, INITIAL_POLICY_EPOCH} from "../registry/AccountPolicy.sol";
import {KeyRegistryStorage as Registry} from "../registry/KeyRegistryStorage.sol";
import {ECDSAValidator} from "../validators/ECDSAValidator.sol";

contract QuantumSafeAccount is IAccount, IAccountExecute, ReentrancyGuard {
    error InvalidOwner();
    error InvalidEntryPoint();
    error OnlyEntryPoint();
    error UnsupportedOperation(uint8 operation);
    error UnsupportedMode(uint8 mode);
    error PolicySnapshotMismatch();
    error SelfCall();
    error ExecutionFailed();

    IEntryPoint public immutable entryPoint;
    StorageMode public immutable storageMode;
    bytes32 public immutable keySalt;

    constructor(address owner, IEntryPoint entryPoint_, StorageMode storageMode_, bytes32 salt) {
        if (owner == address(0)) revert InvalidOwner();
        if (address(entryPoint_) == address(0)) revert InvalidEntryPoint();
        Registry.deriveKeyId(address(this), salt);
        entryPoint = entryPoint_;
        storageMode = storageMode_;
        keySalt = salt;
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
        _checkSnapshot(base, header);
        (address target,,) = Operation.decodeExecution(payload);
        if (target == address(this)) revert SelfCall();

        Signature.Envelope memory envelope = Signature.decode(userOp.signature);
        if (envelope.mode != LEGACY) revert UnsupportedMode(envelope.mode);
        if (envelope.keyId != header.expectedKeyId || envelope.policyEpoch != header.expectedEpoch) {
            revert PolicySnapshotMismatch();
        }

        bytes32 digest = Signature.signingDigest(
            Operation.domain(header.operation), block.chainid, address(this), address(entryPoint), userOpHash, envelope
        );
        bool valid = ECDSAValidator.isValid(Registry.signer(base), digest, envelope.ecdsaSignature);
        validationData = Signature.packValidationData(!valid, envelope.validUntil, envelope.validAfter);

        if (missingAccountFunds != 0) {
            // EntryPoint independently checks the resulting deposit and handles an unsuccessful prefund.
            (bool paid,) = payable(msg.sender).call{value: missingAccountFunds}("");
            (paid);
        }
    }

    function executeUserOp(PackedUserOperation calldata userOp, bytes32) external override nonReentrant onlyEntryPoint {
        (Operation.Header memory header, bytes calldata payload) = Operation.decodeHeader(userOp.callData);
        _checkSnapshot(Registry.baseSlot(address(this)), header);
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

    function _checkSnapshot(bytes32 base, Operation.Header memory header) private view {
        if (header.operation != Operation.EXECUTE) revert UnsupportedOperation(header.operation);
        (uint8 mode, uint64 epoch) = Registry.policy(base);
        if (mode != LEGACY) revert UnsupportedMode(mode);
        if (header.expectedMode != LEGACY || header.expectedKeyId != bytes32(0) || header.expectedEpoch != epoch) {
            revert PolicySnapshotMismatch();
        }
    }
}
