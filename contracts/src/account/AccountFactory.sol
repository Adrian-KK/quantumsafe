// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {RecoveryStorage as Recovery} from "../recovery/RecoveryStorage.sol";
import {IEntryPoint} from "@account-abstraction/interfaces/IEntryPoint.sol";
import {StorageMode} from "../registry/AccountPolicy.sol";
import {KeyRegistryStorage as Registry} from "../registry/KeyRegistryStorage.sol";
import {IMLDSAValidator} from "../validators/IMLDSAValidator.sol";
import {QuantumSafeAccount} from "./QuantumSafeAccount.sol";

contract AccountFactory {
    IEntryPoint public immutable entryPoint;
    StorageMode public immutable storageMode;
    IMLDSAValidator public immutable mldsaValidator;
    uint48 public immutable recoveryDelay;

    constructor(IEntryPoint entryPoint_, StorageMode storageMode_, IMLDSAValidator mldsaValidator_, uint48 delay) {
        if (address(entryPoint_) == address(0)) revert QuantumSafeAccount.InvalidEntryPoint();
        if (address(mldsaValidator_) == address(0)) revert QuantumSafeAccount.InvalidMLDSAValidator();
        Recovery.checkDelay(delay);
        recoveryDelay = delay;
        entryPoint = entryPoint_;
        storageMode = storageMode_;
        mldsaValidator = mldsaValidator_;
    }

    function createAccount(address owner, bytes32 salt) external returns (QuantumSafeAccount account) {
        address predicted = getAddress(owner, salt);
        if (predicted.code.length != 0) return QuantumSafeAccount(payable(predicted));
        return new QuantumSafeAccount{salt: salt}(owner, entryPoint, storageMode, salt, mldsaValidator, recoveryDelay);
    }

    function getAddress(address owner, bytes32 salt) public view returns (address predicted) {
        if (owner == address(0)) revert QuantumSafeAccount.InvalidOwner();
        bytes32 initCodeHash = keccak256(
            abi.encodePacked(
                type(QuantumSafeAccount).creationCode,
                abi.encode(owner, entryPoint, storageMode, salt, mldsaValidator, recoveryDelay)
            )
        );
        predicted = Create2.computeAddress(salt, initCodeHash);
        Registry.deriveKeyId(predicted, salt);
    }
}
